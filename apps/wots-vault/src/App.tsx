import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { ccc } from "@ckb-ccc/core";
import {
  AlertTriangle,
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Copy,
  Cpu,
  Download,
  ExternalLink,
  Globe,
  Lock,
  Moon,
  Plus,
  RefreshCw,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sun,
  Upload,
  Wallet,
  X,
  Zap,
} from "lucide-react";
import {
  DEFAULT_PARTIAL_FEE_RATE_SH_PER_KB,
  DEVNET_ACCOUNT_1_ADDRESS,
  assertApprovedPartialFeeUnchanged,
  broadcastFrozenSignedTxHex,
  broadcastSponsoredPartialTx,
  buildVaultLockScript,
  createNetworkClient,
  estimatePartialSponsoredTxSizeBytes,
  fetchVaultChainSafetyObservation,
  fetchVaultChainStatus,
  finalizeAndBroadcastSweep,
  formatCkb,
  getSponsorBalance,
  getTxStatus,
  planSponsoredPartialTx,
  resolveFrozenSignedTxHex,
  signSponsoredPartialWithDummyWitness,
  vaultLockToAddress,
  type PreparedSweepTx,
} from "./ckb";
import {
  canRetryFrozenBurn,
  canSyncBurnToGuard,
  getBurnLifecycle,
  isBurnConfirmedOnChain,
  uiTxStatusForBurn,
} from "./burnLifecycle";
import { ChainInspector } from "./components/ChainInspector";
import { CopyButton } from "./components/CopyButton";
import { GuardLanConnectBox } from "./components/GuardLanConnectBox";
import { HoldToSignButton } from "./components/HoldToSignButton";
import { QrCodeBox } from "./components/QrCodeBox";
import { ErrorBoundary } from "./components/ErrorBoundary";
import {
  LOCALE_STORAGE_KEY,
  TRANSLATIONS,
  loadInitialLocale,
  type Locale,
} from "./i18n";
import {
  estimatePassphraseStrength,
  normalizeGuardCodeInput,
  validateNewPassphraseClient,
  verifyGuardCode6,
  type GuardQrSession,
  type GuardStatus,
} from "./mobileGuardProtocol";
import {
  PREVIEW_DEPLOYMENTS,
  PREVIEW_RECIPIENT_ADDRESS,
  PREVIEW_TIP_BLOCK,
  buildPreviewDigest,
  buildPreviewDualInspection,
  clearPreviewLockedIntent,
  createInitialPreviewGuardState,
  createInitialPreviewState,
  isBrowserPreview,
  previewBeginHandover,
  previewBeginPairing,
  previewBuildApproveQr,
  previewBuildBurnQr,
  previewConfirmHandover,
  previewConfirmPairing,
  previewGetBackupQr,
  previewGuardToStatus,
  previewToSnapshot,
  previewVerifyBackupCode,
  savePreviewGuardState,
  savePreviewLockedIntent,
  type PreviewGuardInternalState,
  type PreviewVaultState,
} from "./previewMock";
import type {
  BurnRecord,
  DeploymentConfig,
  DualChainInspection,
  ImportBackupResult,
  KeystoreStatus,
  LockSweepIntentResult,
  LockedSweepIntent,
  NodeFeePolicy,
  PreparedSweepQuote,
  SighashMode,
  SignVaultResult,
  TxOnChainStatus,
  VaultChainStatus,
  VaultChainObservation,
  ChainSafetyReport,
  VaultInfo,
  VaultVariant,
  WalletSnapshot,
} from "./types";

interface VaultView extends VaultInfo {
  address: string;
  chainStatus: VaultChainStatus;
  liveCells: ccc.Cell[];
}

type NavPage = "assets" | "inspector" | "settings";
type HomeTab = "tokens" | "vaults" | "activity";
type ActiveSheet = "none" | "send" | "receive" | "speedup";
type ThemeMode = "dark" | "light";

const FALLBACK_SAMPLE_DIGEST =
  "0x2e110d6aeefc6097312010872e17674d6f6425277f8333c7d060e0fbd3427bbc";

const isValidPrivateKeyHex = (raw: string): boolean => /^0x[0-9a-fA-F]{64}$/.test(raw.trim());
const parseWholeBigInt = (raw: string): bigint | null => {
  const trimmed = raw.trim();
  return /^\d+$/.test(trimmed) ? BigInt(trimmed) : null;
};

function scriptIdOfDeployment(dep: DeploymentConfig): string {
  return `${dep.network}|${dep.codeHash.toLowerCase()}|${dep.hashType.toLowerCase()}`;
}

function isVaultAddressUnlocked(v: VaultInfo): boolean {
  return v.addressUnlocked !== undefined ? v.addressUnlocked : v.backupConfirmed !== false;
}

function truncateMiddle(value: string, head = 10, tail = 6): string {
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

export function App() {
  const previewMode = isBrowserPreview();

  const [locale, setLocale] = useState<Locale>(loadInitialLocale);
  const t = TRANSLATIONS[locale];

  const [theme, setTheme] = useState<ThemeMode>(() => {
    try {
      const saved = localStorage.getItem("wots-vault-theme");
      return saved === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });

  const [navPage, setNavPage] = useState<NavPage>("assets");
  const [homeTab, setHomeTab] = useState<HomeTab>("tokens");
  const [activeSheet, setActiveSheet] = useState<ActiveSheet>("none");
  const [sendStep, setSendStep] = useState<"form" | "confirm">("form");

  const [deployments, setDeployments] = useState<DeploymentConfig[]>([]);
  const [selectedNetwork, setSelectedNetwork] = useState<string>("testnet");
  const [selectedVariant, setSelectedVariant] = useState<VaultVariant>("wots-c");

  const [client, setClient] = useState<ccc.ClientPublicTestnet | null>(null);
  const [tipBlock, setTipBlock] = useState<string>("-");
  const [keystoreStatus, setKeystoreStatus] = useState<KeystoreStatus | null>(() =>
    previewMode
      ? {
          initialized: true,
          unlocked: true,
          keystorePath: "~/.woov/keystore.enc",
        }
      : null,
  );
  const [wallet, setWallet] = useState<WalletSnapshot | null>(null);
  const [vaultViews, setVaultViews] = useState<VaultView[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

  // Auth / Keystore Lock & Backup state
  const [authTab, setAuthTab] = useState<"main" | "import">("main");
  const [authPassphrase, setAuthPassphrase] = useState<string>("");
  const [authConfirmPass, setAuthConfirmPass] = useState<string>("");
  const [authBackupJson, setAuthBackupJson] = useState<string>("");

  const [currPassInput, setCurrPassInput] = useState<string>("");
  const [newPassInput, setNewPassInput] = useState<string>("");
  const [confirmNewPassInput, setConfirmNewPassInput] = useState<string>("");
  const [importModalOpen, setImportModalOpen] = useState<boolean>(false);
  const [importLocalPass, setImportLocalPass] = useState<string>("");
  const [importBackupJson, setImportBackupJson] = useState<string>("");
  const [importBackupPass, setImportBackupPass] = useState<string>("");

  // Dev-only browser preview store (inactive inside real Tauri desktop runtime)
  const [previewStore, setPreviewStore] = useState<Record<VaultVariant, PreviewVaultState[]>>(
    createInitialPreviewState,
  );
  const [previewGuard, setPreviewGuard] = useState<PreviewGuardInternalState>(
    createInitialPreviewGuardState,
  );

  // Mobile Guard state & modal flows
  const [guardStatus, setGuardStatus] = useState<GuardStatus | null>(null);
  const [deviceNameInput, setDeviceNameInput] = useState<string>("");
  const [guardModal, setGuardModal] = useState<{
    kind: "pair" | "backup" | "burn" | "handover";
    session: GuardQrSession;
    variant?: VaultVariant;
    index?: number;
  } | null>(null);
  const [guardCodeInput, setGuardCodeInput] = useState<string>("");
  const [guardModalError, setGuardModalError] = useState<string | null>(null);
  const [sendApproveSession, setSendApproveSession] = useState<GuardQrSession | null>(null);
  const [sendApproveCode, setSendApproveCode] = useState<string>("");
  const [sendError, setSendError] = useState<string | null>(null);
  const [lostPhoneModalOpen, setLostPhoneModalOpen] = useState<boolean>(false);
  const [lostPhoneError, setLostPhoneError] = useState<string | null>(null);
  const [lostPhonePass, setLostPhonePass] = useState<string>("");
  const [lostPhoneConfirmed, setLostPhoneConfirmed] = useState<boolean>(false);
  const [lostPhoneChainSynced, setLostPhoneChainSynced] = useState<boolean>(false);
  const [lostPhoneSyncedTip, setLostPhoneSyncedTip] = useState<number | null>(null);
  const chainSafetyRunningRef = useRef<boolean>(false);
  const selectionRef = useRef<{
    selectedNetwork: string;
    selectedVariant: VaultVariant;
    selectedIndex: number;
  }>({
    selectedNetwork,
    selectedVariant,
    selectedIndex,
  });
  selectionRef.current = { selectedNetwork, selectedVariant, selectedIndex };
  const [companionUrlInput, setCompanionUrlInput] = useState<string>(() => {
    try {
      const saved = localStorage.getItem("woov-guard-companion-url");
      if (saved !== null) return saved;
      const loc = window.location;
      const ok = !("__TAURI_INTERNALS__" in window) && (loc.protocol === "http:" || loc.protocol === "https:");
      return ok ? `${loc.origin}${loc.pathname}?mode=guard` : "";
    } catch {
      return "";
    }
  });
  const chainSafetyPendingRef = useRef<boolean>(false);
  const runChainSafetyRef = useRef<() => Promise<void>>(async () => {});

  // Optional user-supplied external Secp256k1 fee payer (strictly empty by default, memory-only)
  const [feePayerPrivKey, setFeePayerPrivKey] = useState<string>("");
  const [feePayerInfo, setFeePayerInfo] = useState<{
    address: string;
    balanceShannons: bigint;
  } | null>(null);

  const [destAddress, setDestAddress] = useState<string>("");
  const [sighashMode, setSighashMode] = useState<SighashMode>("partial");
  const [allFeeTier, setAllFeeTier] = useState<"low" | "normal" | "high" | "custom">("normal");
  const [allCustomFeeRate, setAllCustomFeeRate] = useState<string>("2000");
  const [preparedQuote, setPreparedQuote] = useState<PreparedSweepQuote | null>(null);
  const [feePolicyHint, setFeePolicyHint] = useState<NodeFeePolicy | null>(null);
  const [partialFeeRate, setPartialFeeRate] = useState<string>("1000");
  const [partialFeeQuote, setPartialFeeQuote] = useState<{
    feeShannons: bigint;
    feeRateShannonsPerKb: bigint;
    sizeBytes: number;
  } | null>(null);
  const [bumpFeeInput, setBumpFeeInput] = useState<string>("500000");
  const [speedupTarget, setSpeedupTarget] = useState<BurnRecord | null>(null);

  // Re-Pair passphrase modal (Route A: required when paired || needsResync in Tauri mode)
  const [repairPassModalOpen, setRepairPassModalOpen] = useState<boolean>(false);
  const [repairPassInput, setRepairPassInput] = useState<string>("");
  const [repairPassError, setRepairPassError] = useState<string | null>(null);

  // Unpaired Backup Unlock Setup Wizard modal
  const [backupWizardVault, setBackupWizardVault] = useState<{
    variant: VaultVariant;
    index: number;
  } | null>(null);
  const [wizardBackupJson, setWizardBackupJson] = useState<string>("");
  const [wizardPassInput, setWizardPassInput] = useState<string>("");
  const [wizardDiskOnlyPhrase, setWizardDiskOnlyPhrase] = useState<string>("");
  const [wizardError, setWizardError] = useState<string | null>(null);
  const [hasLegacyV1Vaults, setHasLegacyV1Vaults] = useState<boolean>(false);

  const [prepared, setPrepared] = useState<PreparedSweepTx | null>(null);
  const [dualInspection, setDualInspection] = useState<DualChainInspection | null>(null);
  const [burnedTxStatus, setBurnedTxStatus] = useState<TxOnChainStatus>("unknown");
  const [copiedHeroAddr, setCopiedHeroAddr] = useState<boolean>(false);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const hasValidFeePayer = isValidPrivateKeyHex(feePayerPrivKey);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("wots-vault-theme", theme);
    } catch {
      // Ignore storage errors
    }
  }, [theme]);

  useEffect(() => {
    document.documentElement.lang = locale === "zh" ? "zh-CN" : "en";
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      // Ignore storage errors
    }
  }, [locale]);

  const closeGuardModal = () => {
    const closing = guardModal;
    setGuardModal(null);
    setGuardModalError(null);
    setGuardCodeInput("");
    if (closing?.kind !== "pair") return;
    // Closing a PAIR dialog (X, backdrop, Escape, Skip) must not leave a pending pairing
    // secret or LAN-mounted base `.woov` alive indefinitely. Active pairing is untouched.
    if (!previewMode) {
      void invoke("cancel_guard_pairing").catch(() => {});
    } else {
      const next = {
        ...previewGuard,
        pendingPairingSecretHex: null,
        pendingPairingDigestHex: null,
      };
      savePreviewGuardState(next);
      setPreviewGuard(next);
    }
  };

  useEffect(() => {
    if (
      activeSheet === "none" &&
      !importModalOpen &&
      !guardModal &&
      !lostPhoneModalOpen &&
      !repairPassModalOpen &&
      !backupWizardVault
    ) {
      return;
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setActiveSheet("none");
        setSendStep("form");
        setImportModalOpen(false);
        setRepairPassModalOpen(false);
        setRepairPassError(null);
        setBackupWizardVault(null);
        setWizardError(null);
        if (guardModal?.kind === "pair") {
          if (!previewMode) {
            void invoke("cancel_guard_pairing").catch(() => {});
          } else {
            const next = {
              ...previewGuard,
              pendingPairingSecretHex: null,
              pendingPairingDigestHex: null,
            };
            savePreviewGuardState(next);
            setPreviewGuard(next);
          }
        }
        setGuardModal(null);
        setGuardModalError(null);
        setLostPhoneModalOpen(false);
        setLostPhoneError(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    activeSheet,
    importModalOpen,
    guardModal,
    lostPhoneModalOpen,
    repairPassModalOpen,
    backupWizardVault,
    previewMode,
    previewGuard,
  ]);

  const activeDeployment = useMemo(() => {
    const exact = deployments.find(
      (d) => d.network === selectedNetwork && d.variant === selectedVariant,
    );
    if (exact) return exact;
    const sameNet = deployments.find((d) => d.network === selectedNetwork);
    return sameNet ?? deployments[0] ?? null;
  }, [deployments, selectedNetwork, selectedVariant]);

  const availableNetworks = useMemo(
    () => Array.from(new Set(deployments.map((d) => d.network))),
    [deployments],
  );

  const availableVariantsForNetwork = useMemo(
    () =>
      new Set(
        deployments
          .filter((d) => d.network === selectedNetwork)
          .map((d) => d.variant ?? "wots-c"),
      ),
    [deployments, selectedNetwork],
  );

  const syncChain = useCallback(
    async (
      snap: WalletSnapshot,
      dep: DeploymentConfig,
      ckbClient: ccc.ClientPublicTestnet,
      feePayerKey: string,
      shouldCommit?: () => boolean,
    ) => {
      const trimmedKey = feePayerKey.trim();
      const [tip, payer] = await Promise.all([
        ckbClient.getTip(),
        isValidPrivateKeyHex(trimmedKey)
          ? getSponsorBalance(ckbClient, trimmedKey).catch(() => null)
          : Promise.resolve(null),
      ]);
      if (shouldCommit && !shouldCommit()) return;

      const views = await Promise.all(
        snap.vaults.map(async (v) => {
          const lockScript = buildVaultLockScript(v.lockArgsHex, dep);
          const address = vaultLockToAddress(lockScript, ckbClient);
          const { status, liveCells } = await fetchVaultChainStatus(
            ckbClient,
            lockScript,
            v.burnRecord,
          );
          return {
            ...v,
            address,
            chainStatus: status,
            liveCells,
          };
        }),
      );
      // Commit the entire chain view atomically only if still the current selection/request.
      if (shouldCommit && !shouldCommit()) return;
      setTipBlock(tip.toString());
      setFeePayerInfo(payer);
      setVaultViews(views);
    },
    [],
  );

  const refreshGuardStatus = useCallback(async () => {
    if (previewMode) return;
    try {
      const st = await invoke<GuardStatus>("get_guard_status");
      setGuardStatus(st);
      setDeviceNameInput((prev) => (prev ? prev : st.deviceName));
    } catch {
      // ignore before unlock
    }
  }, [previewMode]);

  // Anti-resurrection post-restore chain verification: queries live cells & spend inputs on CKB
  // RPC for every quarantined secret and applies the fail-closed Rust state machine.
  const runChainSafetyCheck = useCallback(async () => {
    if (previewMode || deployments.length === 0) return;
    if (chainSafetyRunningRef.current) {
      chainSafetyPendingRef.current = true;
      return;
    }
    chainSafetyRunningRef.current = true;
    try {
      const [snapC, snapPlus] = await Promise.all([
        invoke<WalletSnapshot>("load_wallet", { variant: "wots-c" }),
        invoke<WalletSnapshot>("load_wallet", { variant: "wots-plus" }),
      ]);
      const targets: { info: VaultInfo; dep: DeploymentConfig }[] = [];
      for (const info of [...snapC.vaults, ...snapPlus.vaults]) {
        if (!info.restoredFromBackup || !info.hasSecretKey) continue; // native local vaults never restricted
        const dep = deployments.find(
          (d) => d.network === selectedNetwork && (d.variant ?? "wots-c") === info.variant,
        );
        if (dep && !info.chainUnverified && (info.chainVerifiedScriptIds ?? []).includes(scriptIdOfDeployment(dep))) {
          continue; // already online-verified on this exact lock script
        }
        // Only verify vaults on the currently selected network; others stay quarantined
        // (never cleared from an unrelated network's empty chain history) until checked there.
        if (dep) targets.push({ info, dep });
      }
      if (targets.length === 0) return;

      setBusyAction((prev) => prev ?? t.guard.chainSafetyChecking);
      const clients = new Map<string, ccc.ClientPublicTestnet>();
      for (const { dep } of targets) {
        if (!clients.has(dep.network)) {
          clients.set(dep.network, await createNetworkClient(dep));
        }
      }

      const observations: VaultChainObservation[] = new Array(targets.length);
      let cursor = 0;
      const worker = async () => {
        while (cursor < targets.length) {
          const idx = cursor++;
          const { info, dep } = targets[idx];
          try {
            const c = clients.get(dep.network)!;
            const lockScript = buildVaultLockScript(info.lockArgsHex, dep);
            observations[idx] = await fetchVaultChainSafetyObservation(
              c,
              lockScript,
              info.lockArgsHex,
              scriptIdOfDeployment(dep),
            );
          } catch {
            // RPC failure / offline: report chainChecked=false so Rust keeps key quarantined.
            observations[idx] = {
              lockArgsHex: info.lockArgsHex,
              scriptId: scriptIdOfDeployment(dep),
              chainChecked: false,
              liveCellCount: 0,
              historyTxCount: 0,
              spendTxCount: 0,
              firstSpendTxHash: null,
            };
          }
        }
      };
      await Promise.all(
        Array.from({ length: Math.min(4, targets.length) }, () => worker()),
      );

      const report = await invoke<ChainSafetyReport>("apply_chain_safety_observations", {
        observations,
      });

      // Guard against publishing stale wallet/notice for a network/variant the user switched away from.
      if (
        selectionRef.current.selectedNetwork !== selectedNetwork ||
        selectionRef.current.selectedVariant !== selectedVariant
      ) {
        return;
      }

      if (
        selectionRef.current.selectedNetwork !== selectedNetwork ||
        selectionRef.current.selectedVariant !== selectedVariant
      ) {
        return;
      }
      const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
        variant: selectedVariant,
      });
      if (
        selectionRef.current.selectedNetwork !== selectedNetwork ||
        selectionRef.current.selectedVariant !== selectedVariant
      ) {
        return;
      }
      setWallet(freshWallet);
      if (activeDeployment && client) {
        await syncChain(
          freshWallet,
          activeDeployment,
          client,
          feePayerPrivKey,
          () =>
            selectionRef.current.selectedNetwork === selectedNetwork &&
            selectionRef.current.selectedVariant === selectedVariant,
        ).catch(() => {});
      }
      await refreshGuardStatus();

      if (report.wipedOnChainLockArgs.length > 0) {
        setNotice({
          kind: "err",
          text: t.guard.chainSafetyWipedWarn(report.wipedOnChainLockArgs.length),
        });
      } else if (report.verifiedActiveCount > 0) {
        setNotice({ kind: "ok", text: t.guard.chainSafetyCheckedOk });
      } else if (report.quarantinedCount > 0) {
        setNotice({
          kind: "err",
          text: t.guard.chainSafetyQuarantinedWarn(report.quarantinedCount),
        });
      }
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      chainSafetyRunningRef.current = false;
      setBusyAction((prev) => (prev === t.guard.chainSafetyChecking ? null : prev));
      if (chainSafetyPendingRef.current) {
        chainSafetyPendingRef.current = false;
        void runChainSafetyRef.current();
      }
    }
  }, [
    previewMode,
    deployments,
    selectedNetwork,
    selectedVariant,
    activeDeployment,
    client,
    feePayerPrivKey,
    syncChain,
    refreshGuardStatus,
    t.guard.chainSafetyChecking,
    t.guard.chainSafetyCheckedOk,
    t.guard.chainSafetyQuarantinedWarn,
    t.guard.chainSafetyWipedWarn,
  ]);

  runChainSafetyRef.current = runChainSafetyCheck;

  useEffect(() => {
    if (previewMode || !keystoreStatus?.unlocked || deployments.length === 0) return;
    void runChainSafetyRef.current();
  }, [
    previewMode,
    keystoreStatus?.unlocked,
    deployments.length,
    selectedNetwork,
    activeDeployment?.codeHash,
  ]);

  useEffect(() => {
    if (!previewMode) return;
    const st = previewGuardToStatus(previewGuard, previewStore);
    setGuardStatus(st);
    setDeviceNameInput((prev) => (prev ? prev : st.deviceName));
  }, [previewMode, previewGuard, previewStore]);

  useEffect(() => {
    if (previewMode) {
      setDeployments(PREVIEW_DEPLOYMENTS);
      setSelectedNetwork("testnet");
      setSelectedVariant("wots-c");
      setDestAddress(PREVIEW_RECIPIENT_ADDRESS);
      return;
    }

    void (async () => {
      try {
        const [list, ks, gs] = await Promise.all([
          invoke<DeploymentConfig[]>("get_deployments"),
          invoke<KeystoreStatus>("get_keystore_status"),
          invoke<GuardStatus>("get_guard_status").catch(() => null),
        ]);
        setDeployments(list);
        setKeystoreStatus(ks);
        if (gs) {
          setGuardStatus(gs);
          setDeviceNameInput(gs.deviceName);
        }
        if (list.length > 0) {
          setSelectedNetwork(list[0].network);
          setSelectedVariant((list[0].variant ?? "wots-c") as VaultVariant);
        }
      } catch (err) {
        setNotice({ kind: "err", text: String(err) });
      }
    })();
  }, [previewMode]);

  useEffect(() => {
    if (!previewMode || !activeDeployment) return;
    const list = previewStore[selectedVariant] ?? previewStore["wots-c"];
    setWallet(previewToSnapshot(list));
    setVaultViews(
      list.map((item) => ({
        ...item.info,
        address: item.address,
        chainStatus: item.chainStatus,
        liveCells: [],
      })),
    );
    setTipBlock(selectedNetwork === "testnet" ? PREVIEW_TIP_BLOCK : "60524");
    setFeePayerInfo(null);
  }, [previewMode, activeDeployment, selectedVariant, selectedNetwork, previewStore]);

  useEffect(() => {
    if (previewMode || !activeDeployment || !keystoreStatus?.unlocked) return;
    let cancelled = false;

    void (async () => {
      try {
        const netLabel =
          activeDeployment.network === "testnet" ? t.common.testnetFull : t.common.devnetFull;
        setBusyAction(t.messages.connecting(netLabel));
        setPrepared(null);
        setDualInspection(null);
        const [snap, ckbClient, snapPlus] = await Promise.all([
          invoke<WalletSnapshot>("load_wallet", { variant: selectedVariant }),
          createNetworkClient(activeDeployment),
          invoke<WalletSnapshot>("load_wallet", { variant: "wots-plus" }).catch(() => null),
        ]);
        if (cancelled) return;
        setHasLegacyV1Vaults(Boolean(snapPlus && snapPlus.vaults.length > 0));
        setClient(ckbClient);
        setWallet(snap);
        await syncChain(snap, activeDeployment, ckbClient, feePayerPrivKey, () => !cancelled);
        await refreshGuardStatus();
        if (!cancelled) setNotice(null);
      } catch (err) {
        if (!cancelled) {
          setClient(null);
          setNotice({ kind: "err", text: String(err) });
        }
      } finally {
        if (!cancelled) setBusyAction(null);
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [
    previewMode,
    activeDeployment,
    selectedVariant,
    keystoreStatus?.unlocked,
    feePayerPrivKey,
    syncChain,
    refreshGuardStatus,
    t,
  ]);

  const selectedVault = useMemo(
    () => vaultViews.find((v) => v.index === selectedIndex) ?? vaultViews[0] ?? null,
    [vaultViews, selectedIndex],
  );

  // Reset prepared send draft ONLY when switching network, variant, or vault index.
  useEffect(() => {
    setPrepared(null);
    setPreparedQuote(null);
    setSendApproveSession(null);
    setSendApproveCode("");
    setSendStep("form");
  }, [selectedNetwork, selectedVariant, selectedIndex]);

  // Sync burned status & inspector digest without clobbering an open Send sheet.
  useEffect(() => {
    const burn = selectedVault?.burnRecord;

    if (!burn) {
      setBurnedTxStatus("unknown");
      if (navPage === "inspector" && selectedVault) {
        const sampleDigest = buildPreviewDigest(selectedVault.index, sighashMode);
        if (previewMode) {
          setDualInspection(buildPreviewDualInspection(sampleDigest, sighashMode === "partial", 1389));
        } else {
          void invoke<DualChainInspection>("inspect_dual_chains", {
            variant: selectedVariant,
            index: selectedVault.index,
            messageDigestHex: sampleDigest,
            partial: sighashMode === "partial",
          })
            .then(setDualInspection)
            .catch(() => {});
        }
      } else {
        setDualInspection(null);
      }
      return;
    }

    if (burn.lastFeeShannons) {
      setBumpFeeInput(String(Math.max(burn.lastFeeShannons * 5, 50_000)));
    }

    if (previewMode) {
      const pMatch = previewStore[selectedVariant]?.find((v) => v.info.index === selectedVault.index);
      setDualInspection(
        buildPreviewDualInspection(
          burn.messageDigestHex,
          burn.sighashMode === "partial",
          burn.ctr ?? 1063,
        ),
      );
      setBurnedTxStatus(pMatch?.txStatus ?? "unknown");
      return;
    }

    void invoke<DualChainInspection>("inspect_dual_chains", {
      variant: selectedVariant,
      index: selectedVault.index,
      messageDigestHex: burn.messageDigestHex,
      partial: burn.sighashMode === "partial",
    })
      .then(setDualInspection)
      .catch(() => {});

    if (client && burn.txHash.startsWith("0x")) {
      void getTxStatus(client, burn.txHash)
        .then(setBurnedTxStatus)
        .catch(() => setBurnedTxStatus("unknown"));
    }
  }, [
    navPage,
    previewMode,
    previewStore,
    selectedVariant,
    sighashMode,
    client,
    selectedVault?.index,
    selectedVault?.burnRecord?.txHash,
    selectedVault?.burnRecord?.messageDigestHex,
    selectedVault?.burnRecord?.sighashMode,
    selectedVault?.burnRecord?.lastFeeShannons,
    selectedVault?.burnRecord?.ctr,
  ]);

  // Keep unconfirmed burned vaults synchronized via uncached node RPC (never CCC cache).
  // Pending/timeout/dropped/unknown/RPC-error states stay in a retryable lifecycle.
  useEffect(() => {
    const burn = selectedVault?.burnRecord;
    if (
      previewMode ||
      !client ||
      !activeDeployment ||
      !keystoreStatus?.unlocked ||
      !burn ||
      !canRetryFrozenBurn(burn)
    ) {
      return;
    }
    let cancelled = false;
    let inFlight = false;
    const tick = async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const rec = await invoke<BurnRecord>("check_burn_tx_status", {
          variant: burn.variant,
          index: burn.index,
          rpcUrl: activeDeployment.rpcUrl,
        });
        if (cancelled) return;
        setBurnedTxStatus(uiTxStatusForBurn(rec));
        setVaultViews((prev) =>
          prev.map((v) =>
            v.index === rec.index && v.variant === rec.variant ? { ...v, burnRecord: rec } : v,
          ),
        );
        setWallet((prev) =>
          prev
            ? {
                ...prev,
                vaults: prev.vaults.map((v) =>
                  v.index === rec.index && v.variant === rec.variant ? { ...v, burnRecord: rec } : v,
                ),
              }
            : prev,
        );
      } catch {
        // Transient local errors never alter persisted recovery state.
      } finally {
        inFlight = false;
      }
    };
    void tick();
    const timer = window.setInterval(() => void tick(), 15_000);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [
    previewMode,
    activeDeployment?.rpcUrl,
    keystoreStatus?.unlocked,
    selectedVault?.index,
    selectedVault?.burnRecord?.variant,
    selectedVault?.burnRecord?.lifecycle,
    selectedVault?.burnRecord?.txHash,
  ]);

  const activityItems = useMemo(() => {
    return vaultViews
      .filter((v): v is VaultView & { burnRecord: BurnRecord } => v.burnRecord !== null)
      .map((v) => {
        const previewStatus = previewMode
          ? previewStore[selectedVariant]?.find((p) => p.info.index === v.index)?.txStatus
          : v.index === selectedVault?.index
            ? burnedTxStatus
            : undefined;
        return {
          vault: v,
          record: v.burnRecord,
          status: previewStatus ?? uiTxStatusForBurn(v.burnRecord),
        };
      })
      .sort((a, b) => b.record.signedAtUnix - a.record.signedAtUnix);
  }, [vaultViews, previewMode, previewStore, selectedVariant, selectedVault?.index, burnedTxStatus]);

  const handleSelectNetwork = (net: string) => {
    setSelectedNetwork(net);
    setNotice(null);
    const hasVariant = deployments.some(
      (d) => d.network === net && d.variant === selectedVariant,
    );
    if (!hasVariant) {
      const firstForNet = deployments.find((d) => d.network === net);
      if (firstForNet?.variant) {
        setSelectedVariant(firstForNet.variant);
      }
    }
  };

  const handleToggleNetwork = () => {
    if (availableNetworks.length < 2) return;
    const nextIdx = (availableNetworks.indexOf(selectedNetwork) + 1) % availableNetworks.length;
    handleSelectNetwork(availableNetworks[nextIdx]);
  };

  const handleRefresh = async () => {
    if (previewMode) {
      setNotice({ kind: "ok", text: t.messages.syncPreviewOk(tipBlock) });
      return;
    }
    if (!activeDeployment || !client) return;
    const reqNet = selectedNetwork;
    const reqVar = selectedVariant;
    const reqIndex = selectedIndex;
    const stillCurrent = () =>
      selectionRef.current.selectedNetwork === reqNet &&
      selectionRef.current.selectedVariant === reqVar;
    const stillSameVault = () => stillCurrent() && selectionRef.current.selectedIndex === reqIndex;
    try {
      setBusyAction(t.messages.syncingChain);
      const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
        variant: reqVar,
      });
      if (!stillCurrent()) return;
      setWallet(freshWallet);
      await syncChain(freshWallet, activeDeployment, client, feePayerPrivKey, stillCurrent);
      if (selectedVault?.burnRecord) {
        const updatedRec = await invoke<BurnRecord>("check_burn_tx_status", {
          variant: selectedVault.burnRecord.variant,
          index: selectedVault.burnRecord.index,
          rpcUrl: activeDeployment.rpcUrl,
        });
        if (stillSameVault()) setBurnedTxStatus(uiTxStatusForBurn(updatedRec));
        const refreshedWallet = await invoke<WalletSnapshot>("load_wallet", { variant: reqVar });
        if (stillCurrent()) {
          setWallet(refreshedWallet);
          await syncChain(refreshedWallet, activeDeployment, client, feePayerPrivKey, stillCurrent);
        }
      }
      if (stillCurrent()) await runChainSafetyCheck();
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  // Explicit per-vault + per-script confirmation for restored keys after online check passes.
  const handleConfirmRestoredVaultChainStatus = async () => {
    if (!selectedVault || !activeDeployment || previewMode) return;
    const la = selectedVault.lockArgsHex.toLowerCase();
    const sid = scriptIdOfDeployment(activeDeployment);
    const reqNet = selectedNetwork;
    const reqVar = selectedVariant;
    const stillCurrent = () =>
      selectionRef.current.selectedNetwork === reqNet &&
      selectionRef.current.selectedVariant === reqVar;
    try {
      setBusyAction(t.messages.syncingChain);
      await invoke<number>("confirm_restored_vaults_chain_status", {
        lockArgsHex: [la],
        scriptId: sid,
      });
      const freshWallet = await invoke<WalletSnapshot>("load_wallet", { variant: reqVar });
      if (!stillCurrent()) return;
      setWallet(freshWallet);
      if (client) {
        await syncChain(freshWallet, activeDeployment, client, feePayerPrivKey, stillCurrent).catch(() => {});
      }
      setSendApproveSession(null);
      setNotice({ kind: "ok", text: t.guard.restoredChainConfirmedOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const formatGuardActionError = (err: unknown): string => {
    const raw = String(err instanceof Error ? err.message : err);
    const lower = raw.toLowerCase();
    if (lower.includes("6-digit pair confirmation code")) return t.guard.invalidPairCodeErr;
    if (lower.includes("6-digit backup confirmation code")) return t.guard.invalidBackupCodeErr;
    if (lower.includes("6-digit burn confirmation code")) return t.guard.invalidBurnCodeErr;
    if (lower.includes("6-digit handover confirmation code")) return t.guard.invalidHandoverCodeErr;
    return raw;
  };

  const handleOpenBackupQr = async (variant: VaultVariant, index: number, explicitVault?: VaultInfo) => {
    if (busyAction) return;
    if (!guardStatus?.paired) {
      setWizardBackupJson("");
      setWizardPassInput("");
      setWizardDiskOnlyPhrase("");
      setWizardError(null);
      setBackupWizardVault({ variant, index });
      return;
    }
    setGuardCodeInput("");
    setGuardModalError(null);
    setBusyAction(t.guard.preparingGuardQr);
    try {
      if (previewMode) {
        const target =
          explicitVault ??
          previewStore[variant]?.find((v) => v.info.index === index)?.info;
        if (!target) return;
        const { nextState, session } = await previewGetBackupQr(previewGuard, target);
        setPreviewGuard(nextState);
        setGuardModal({ kind: "backup", session, variant, index });
        return;
      }
      const session = await invoke<GuardQrSession>("get_vault_backup_qr", {
        variant,
        index,
      });
      setGuardModal({ kind: "backup", session, variant, index });
    } catch (err) {
      setNotice({ kind: "err", text: String(err instanceof Error ? err.message : err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmLocalBackupWizard = async () => {
    if (!backupWizardVault || busyAction) return;
    setWizardError(null);
    if (!wizardBackupJson.trim()) {
      setWizardError(t.auth.missingBackupErr);
      return;
    }
    if (!wizardPassInput) {
      setWizardError(t.auth.passphraseTooShort);
      return;
    }
    if (previewMode) {
      const now = Math.floor(Date.now() / 1000);
      setPreviewStore((prev) => ({
        ...prev,
        [backupWizardVault.variant]: prev[backupWizardVault.variant].map((v) => ({
          ...v,
          info: {
            ...v.info,
            localBackupExportedAt: now,
            addressUnlocked: true,
          },
        })),
      }));
      setBackupWizardVault(null);
      setNotice({ kind: "ok", text: t.guard.localBackupVerifiedOk });
      return;
    }
    try {
      setBusyAction(t.auth.importingBusy);
      const snap = await invoke<WalletSnapshot>("confirm_local_backup_verified", {
        backupJson: wizardBackupJson,
        passphrase: wizardPassInput,
      });
      setWallet(snap);
      if (activeDeployment && client) {
        await syncChain(snap, activeDeployment, client, feePayerPrivKey).catch(() => {});
      }
      setBackupWizardVault(null);
      setWizardBackupJson("");
      setWizardPassInput("");
      setNotice({ kind: "ok", text: t.guard.localBackupVerifiedOk });
    } catch (err) {
      setWizardError(String(err instanceof Error ? err.message : err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmDiskOnlyWizard = async () => {
    if (!backupWizardVault || busyAction) return;
    setWizardError(null);
    if (wizardDiskOnlyPhrase.trim().toUpperCase() !== "DISK ONLY") {
      setWizardError('Please type "DISK ONLY" to confirm.');
      return;
    }
    if (previewMode) {
      const { variant, index } = backupWizardVault;
      setPreviewStore((prev) => ({
        ...prev,
        [variant]: prev[variant].map((v) =>
          v.info.index === index
            ? {
                ...v,
                info: {
                  ...v.info,
                  guardBackupVerified: false,
                  unbackedRiskAcknowledged: true,
                  addressUnlocked: true,
                  backupConfirmed: false,
                },
              }
            : v,
        ),
      }));
      setBackupWizardVault(null);
      setWizardDiskOnlyPhrase("");
      setNotice({ kind: "ok", text: t.guard.diskOnlyUnlockedOk(index) });
      return;
    }
    try {
      const { variant, index } = backupWizardVault;
      setBusyAction(t.messages.syncingChain);
      const snap = await invoke<WalletSnapshot>("acknowledge_unbacked_vault_risk", {
        variant,
        index,
        confirmationPhrase: wizardDiskOnlyPhrase.trim(),
      });
      setWallet(snap);
      if (activeDeployment && client) {
        await syncChain(snap, activeDeployment, client, feePayerPrivKey).catch(() => {});
      }
      setBackupWizardVault(null);
      setWizardDiskOnlyPhrase("");
      setNotice({ kind: "ok", text: t.guard.diskOnlyUnlockedOk(index) });
    } catch (err) {
      setWizardError(String(err instanceof Error ? err.message : err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleOpenBurnSyncQr = async (variant: VaultVariant, index: number, explicitVault?: VaultInfo) => {
    if (busyAction) return;
    setGuardCodeInput("");
    setGuardModalError(null);
    setBusyAction(t.guard.preparingGuardQr);
    try {
      if (previewMode) {
        const target =
          explicitVault ??
          previewStore[variant]?.find((v) => v.info.index === index)?.info;
        if (!target?.burnRecord || !canSyncBurnToGuard(target.burnRecord)) return;
        const session = await previewBuildBurnQr(previewGuard, target);
        setGuardModal({ kind: "burn", session, variant, index });
        return;
      }
      const session = await invoke<GuardQrSession>("get_burn_receipt_qr", {
        variant,
        index,
        rpcUrl: activeDeployment?.rpcUrl ?? null,
      });
      setGuardModal({ kind: "burn", session, variant, index });
    } catch (err) {
      setNotice({ kind: "err", text: String(err instanceof Error ? err.message : err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleStartPairing = async () => {
    if (busyAction) return;
    if (!previewMode && (guardStatus?.paired || guardStatus?.needsResync)) {
      setRepairPassInput("");
      setRepairPassError(null);
      setRepairPassModalOpen(true);
      return;
    }
    setGuardCodeInput("");
    setGuardModalError(null);
    setBusyAction(t.guard.preparingGuardQr);
    try {
      if (previewMode) {
        const { nextState, session } = await previewBeginPairing(previewGuard);
        setPreviewGuard(nextState);
        setGuardModal({ kind: "pair", session });
        return;
      }
      const session = await invoke<GuardQrSession>("begin_guard_pairing", {
        passphrase: null,
      });
      setGuardModal({ kind: "pair", session });
    } catch (err) {
      setNotice({ kind: "err", text: String(err instanceof Error ? err.message : err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmRepairPassphrase = async () => {
    if (busyAction || !repairPassInput) return;
    setRepairPassError(null);
    setBusyAction(t.guard.preparingGuardQr);
    try {
      const session = await invoke<GuardQrSession>("begin_guard_pairing", {
        passphrase: repairPassInput,
      });
      setRepairPassModalOpen(false);
      setRepairPassInput("");
      setGuardCodeInput("");
      setGuardModalError(null);
      setGuardModal({ kind: "pair", session });
    } catch (err) {
      setRepairPassError(String(err instanceof Error ? err.message : err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleStartHandover = async () => {
    if (busyAction) return;
    setGuardCodeInput("");
    setGuardModalError(null);
    setBusyAction(t.guard.preparingGuardQr);
    try {
      if (previewMode) {
        const { nextState, session } = await previewBeginHandover(previewGuard);
        setPreviewGuard(nextState);
        setGuardModal({ kind: "handover", session });
        return;
      }
      const session = await invoke<GuardQrSession>("begin_guard_handover");
      setGuardModal({ kind: "handover", session });
    } catch (err) {
      setNotice({ kind: "err", text: String(err instanceof Error ? err.message : err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSaveDeviceName = async () => {
    const trimmed = deviceNameInput.trim();
    if (!trimmed) return;
    if (previewMode) {
      const next = { ...previewGuard, deviceName: trimmed };
      savePreviewGuardState(next);
      setPreviewGuard(next);
      setNotice({ kind: "ok", text: t.guard.deviceNameSavedOk });
      return;
    }
    try {
      const st = await invoke<GuardStatus>("set_guard_device_name", { deviceName: trimmed });
      setGuardStatus(st);
      setDeviceNameInput(st.deviceName);
      setNotice({ kind: "ok", text: t.guard.deviceNameSavedOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    }
  };

  const handleConfirmGuardModal = async () => {
    if (!guardModal || busyAction) return;
    const code = normalizeGuardCodeInput(guardCodeInput);
    if (code.length !== 6) return;

    setGuardModalError(null);
    setBusyAction(t.guard.verifyingCodeBusy);
    try {
      if (previewMode) {
        if (guardModal.kind === "pair") {
          const next = await previewConfirmPairing(previewGuard, code);
          setPreviewGuard(next);
          setPreviewStore((prev) => ({
            "wots-c": prev["wots-c"].map((v) => ({
              ...v,
              info: { ...v.info, backupConfirmed: true },
            })),
            "wots-plus": prev["wots-plus"].map((v) => ({
              ...v,
              info: { ...v.info, backupConfirmed: true },
            })),
          }));
          setGuardModal(null);
          setGuardCodeInput("");
          setGuardModalError(null);
          setNotice({ kind: "ok", text: t.guard.pairConfirmedOk });
        } else if (guardModal.kind === "backup" && guardModal.variant && guardModal.index != null) {
          const target = previewStore[guardModal.variant]?.find(
            (v) => v.info.index === guardModal.index,
          )?.info;
          if (!target) return;
          const next = await previewVerifyBackupCode(previewGuard, target, code);
          setPreviewGuard(next);
          setPreviewStore((prev) => ({
            ...prev,
            [guardModal.variant!]: prev[guardModal.variant!].map((v) =>
              v.info.index === guardModal.index
                ? { ...v, info: { ...v.info, backupConfirmed: true } }
                : v,
            ),
          }));
          setGuardModal(null);
          setGuardCodeInput("");
          setGuardModalError(null);
          setNotice({ kind: "ok", text: t.guard.backupConfirmedOk(guardModal.index) });
        } else if (guardModal.kind === "burn" && guardModal.variant && guardModal.index != null) {
          const target = previewStore[guardModal.variant]?.find(
            (v) => v.info.index === guardModal.index,
          )?.info;
          if (!target?.burnRecord || !previewGuard.activePairingSecretHex) return;
          const ok = await verifyGuardCode6(
            previewGuard.activePairingSecretHex,
            "BURN",
            previewGuard.deviceId,
            target.lockArgsHex.toLowerCase(),
            target.burnRecord.txHash.toLowerCase(),
            code,
          );
          if (!ok) throw new Error("Invalid 6-digit BURN confirmation code");
          setPreviewStore((prev) => ({
            ...prev,
            [guardModal.variant!]: prev[guardModal.variant!].map((v) =>
              v.info.index === guardModal.index && v.info.burnRecord
                ? {
                    ...v,
                    info: {
                      ...v.info,
                      burnRecord: {
                        ...v.info.burnRecord,
                        burnSyncedToGuard: true,
                        lifecycle: "guard_burn_archived",
                        broadcastCompleted: true,
                      },
                    },
                  }
                : v,
            ),
          }));
          const nextGuard = { ...previewGuard, revision: previewGuard.revision + 1 };
          savePreviewGuardState(nextGuard);
          setPreviewGuard(nextGuard);
          setGuardModal(null);
          setGuardCodeInput("");
          setGuardModalError(null);
          setNotice({ kind: "ok", text: t.guard.burnSyncedOk(guardModal.index) });
        } else if (guardModal.kind === "handover") {
          const next = await previewConfirmHandover(previewGuard, code);
          setPreviewGuard(next);
          setGuardModal(null);
          setGuardCodeInput("");
          setGuardModalError(null);
          setNotice({ kind: "ok", text: t.guard.handoverConfirmedOk });
        }
      } else {
        // Phase 1: commit ONLY the confirmation command on PC. Once this succeeds, the modal
        // MUST close on success — post-confirm RPC chain sync failures are non-fatal background
        // refreshes and must never masquerade as "wrong code / pairing failed".
        if (guardModal.kind === "pair") {
          const st = await invoke<GuardStatus>("confirm_guard_pairing", { code });
          setGuardStatus(st);
        } else if (guardModal.kind === "backup" && guardModal.variant && guardModal.index != null) {
          const snap = await invoke<WalletSnapshot>("confirm_vault_backup", {
            variant: guardModal.variant,
            index: guardModal.index,
            code,
          });
          setWallet(snap);
        } else if (guardModal.kind === "burn" && guardModal.variant && guardModal.index != null) {
          await invoke<BurnRecord>("confirm_burn_receipt_sync", {
            variant: guardModal.variant,
            index: guardModal.index,
            code,
            rpcUrl: activeDeployment?.rpcUrl ?? null,
          });
        } else if (guardModal.kind === "handover") {
          const st = await invoke<GuardStatus>("confirm_guard_handover", { code });
          setGuardStatus(st);
        }

        const closedKind = guardModal.kind;
        const closedIndex = guardModal.index ?? 0;
        setGuardModal(null);
        setGuardCodeInput("");
        setGuardModalError(null);
        if (closedKind === "pair") setNotice({ kind: "ok", text: t.guard.pairConfirmedOk });
        else if (closedKind === "backup") setNotice({ kind: "ok", text: t.guard.backupConfirmedOk(closedIndex) });
        else if (closedKind === "burn") setNotice({ kind: "ok", text: t.guard.burnSyncedOk(closedIndex) });
        else if (closedKind === "handover") setNotice({ kind: "ok", text: t.guard.handoverConfirmedOk });

        // Phase 2: best-effort local wallet / chain refresh after modal already closed.
        if (closedKind !== "handover") {
          try {
            await refreshGuardStatus();
            const snap = await invoke<WalletSnapshot>("load_wallet", { variant: selectedVariant });
            setWallet(snap);
            if (activeDeployment && client) {
              await syncChain(snap, activeDeployment, client, feePayerPrivKey).catch(() => {});
            }
          } catch {
            // Already committed on PC; background refresh will retry on next manual refresh.
          }
        }
        return;
      }
    } catch (err) {
      setGuardModalError(formatGuardActionError(err));
    } finally {
      setBusyAction(null);
    }
  };

  const verifyChainSyncForRecovery = async (): Promise<number | null> => {
    setLostPhoneError(null);
    if (previewMode) {
      const tipNum = Number(PREVIEW_TIP_BLOCK);
      setLostPhoneChainSynced(true);
      setLostPhoneSyncedTip(tipNum);
      setNotice({ kind: "ok", text: t.messages.syncPreviewOk(PREVIEW_TIP_BLOCK) });
      return tipNum;
    }
    if (!activeDeployment || !client) {
      setLostPhoneChainSynced(false);
      setLostPhoneSyncedTip(null);
      setLostPhoneError(t.guard.chainSyncRequiredErr);
      return null;
    }
    try {
      setBusyAction(t.messages.syncingChain);
      const [freshWallet, tip] = await Promise.all([
        invoke<WalletSnapshot>("load_wallet", { variant: selectedVariant }),
        client.getTip(),
      ]);
      const tipNum = Number(tip);
      if (!Number.isFinite(tipNum) || tipNum <= 0) {
        throw new Error("Invalid CKB tip block number");
      }
      setWallet(freshWallet);
      await syncChain(freshWallet, activeDeployment, client, feePayerPrivKey);
      setLostPhoneChainSynced(true);
      setLostPhoneSyncedTip(tipNum);
      return tipNum;
    } catch (err) {
      setLostPhoneChainSynced(false);
      setLostPhoneSyncedTip(null);
      setLostPhoneError(`${t.guard.chainSyncRequiredErr} (${String(err instanceof Error ? err.message : err)})`);
      return null;
    } finally {
      setBusyAction(null);
    }
  };

  const handleResetLostPhone = async () => {
    if (!lostPhoneConfirmed || !lostPhoneChainSynced || !lostPhoneSyncedTip || lostPhoneSyncedTip <= 0 || busyAction) {
      return;
    }
    setLostPhoneError(null);
    if (previewMode) {
      const resetBase: PreviewGuardInternalState = {
        ...previewGuard,
        paired: false,
        needsHandover: false,
        needsResync: false,
        recoveryPending: true,
        activePairingSecretHex: null,
        revision: previewGuard.revision + 1,
      };
      const { nextState, session } = await previewBeginPairing(resetBase);
      setPreviewGuard(nextState);
      setLostPhoneModalOpen(false);
      setLostPhonePass("");
      setLostPhoneConfirmed(false);
      setLostPhoneChainSynced(false);
      setLostPhoneSyncedTip(null);
      setGuardCodeInput("");
      setGuardModalError(null);
      setGuardModal({ kind: "pair", session });
      return;
    }
    try {
      setBusyAction(t.auth.unlockingBusy);
      const session = await invoke<GuardQrSession>("reset_guard_for_lost_phone", {
        passphrase: lostPhonePass,
        confirmedPrimary: lostPhoneConfirmed,
        rpcUrl: activeDeployment?.rpcUrl ?? null,
      });
      await refreshGuardStatus();
      setLostPhoneModalOpen(false);
      setLostPhonePass("");
      setLostPhoneConfirmed(false);
      setLostPhoneChainSynced(false);
      setLostPhoneSyncedTip(null);
      setGuardCodeInput("");
      setGuardModalError(null);
      setGuardModal({ kind: "pair", session });
    } catch (err) {
      setLostPhoneError(String(err instanceof Error ? err.message : err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRetryFrozenBroadcast = async (vault: VaultView, forcePartialResponsor = false) => {
    const burn = vault.burnRecord;
    if (!burn || !canRetryFrozenBurn(burn)) return;
    if (!burn.witnessLockHex) {
      setNotice({ kind: "err", text: "Missing frozen witness lock bytes" });
      return;
    }
    if (previewMode) {
      setPreviewStore((prev) => ({
        ...prev,
        [burn.variant]: prev[burn.variant].map((v) =>
          v.info.index === burn.index && v.info.burnRecord
            ? {
                ...v,
                info: {
                  ...v.info,
                  burnRecord: {
                    ...v.info.burnRecord,
                    lifecycle: "confirmed_on_chain",
                    lastObservedStatus: "committed",
                    confirmations: 6,
                    broadcastCompleted: true,
                  },
                },
                txStatus: "committed",
              }
            : v,
        ),
      }));
      setNotice({ kind: "ok", text: t.guard.retryBroadcastOk("confirmed_on_chain", burn.txHash) });
      return;
    }
    if (!client || !activeDeployment) return;

    const timeoutMs = activeDeployment.network === "testnet" ? 180_000 : 30_000;
    const exactSignedHex = resolveFrozenSignedTxHex(burn);
    try {
      setBusyAction(t.messages.waitingCommit);
      let res: { txHash: string; cycles: number | null; status: TxOnChainStatus; fee: number };

      if (exactSignedHex && !forcePartialResponsor) {
        // Exact byte-for-byte rebroadcast of the frozen signed transaction. Zero signing.
        try {
          const exact = await broadcastFrozenSignedTxHex(
            client,
            exactSignedHex,
            true,
            timeoutMs,
          );
          res = {
            txHash: exact.txHash,
            cycles: exact.cycles,
            status: exact.status,
            fee: burn.lastFeeShannons ?? 0,
          };
        } catch (sendErr) {
          await invoke("update_burn_receipt", {
            variant: burn.variant,
            index: burn.index,
            txHash: burn.txHash,
            incrementBump: false,
            broadcastOutcome: "rpc_error",
          }).catch(() => {});
          const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
            variant: selectedVariant,
          }).catch(() => null);
          if (freshWallet) setWallet(freshWallet);
          setBurnedTxStatus("unknown");
          setNotice({ kind: "err", text: t.guard.retryBroadcastErrorKept(String(sendErr)) });
          return;
        }
      } else if (burn.sighashMode === "partial") {
        // Legacy fallback when no full signed bytes were saved: reuses the SAME frozen WOTS
        // witness (never a second WOTS signature) with a freshly signed sponsor input.
        if (!hasValidFeePayer) {
          setNotice({ kind: "err", text: t.messages.partialKeyMissingErr });
          return;
        }
        if (!burn.partialOutputShannons || burn.partialInputs.length === 0) {
          setNotice({ kind: "err", text: t.messages.missingPartialPayloadErr });
          return;
        }
        const fee = BigInt(burn.lastFeeShannons ?? 2000);
        const partialRes = await broadcastSponsoredPartialTx(
          client,
          {
            deployment: activeDeployment,
            partialInputs: burn.partialInputs,
            destinationAddress: burn.destination,
            outputShannons: BigInt(burn.partialOutputShannons),
            frozenWitnessLockHex: burn.witnessLockHex,
            sponsorPrivKeyHex: feePayerPrivKey.trim(),
            fee: {
              feeRateShannonsPerKb: DEFAULT_PARTIAL_FEE_RATE_SH_PER_KB,
              minFeeShannons: fee,
              ...(forcePartialResponsor
                ? {}
                : { replaceTxHash: burn.txHash || undefined }),
              excludeTxHashes: burn.txHash ? [burn.txHash] : [],
            },
          },
          {
            beforeSend: async (signedTxBytesHex) => {
              await invoke("update_burn_receipt", {
                variant: burn.variant,
                index: burn.index,
                txHash: burn.txHash,
                feeShannons: Number(fee),
                incrementBump: forcePartialResponsor,
                signedTxBytesHex,
              });
            },
          },
        );
        res = {
          txHash: partialRes.txHash,
          cycles: partialRes.cycles,
          status: "pending",
          fee: Number(partialRes.feeShannons),
        };
      } else {
        setNotice({ kind: "err", text: t.guard.missingFrozenTxHexErr });
        return;
      }

      // RPC accepted the exact bytes — this is rpc_accepted_pending, NOT confirmed_on_chain.
      await invoke("update_burn_receipt", {
        variant: burn.variant,
        index: burn.index,
        txHash: res.txHash,
        cycles: res.cycles,
        feeShannons: res.fee,
        incrementBump: false,
        broadcastOutcome:
          res.status === "rejected"
            ? "rejected"
            : res.status === "pending"
              ? "rpc_accepted"
              : res.status === "unknown"
                ? "rpc_accepted"
                : "rpc_accepted",
      });
      // Direct uncached Rust RPC verification (>= 6 confirmations required for confirmed_on_chain).
      const checked = await invoke<BurnRecord>("check_burn_tx_status", {
        variant: burn.variant,
        index: burn.index,
        rpcUrl: activeDeployment.rpcUrl,
      }).catch(() => null);
      const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
        variant: selectedVariant,
      });
      setWallet(freshWallet);
      await syncChain(freshWallet, activeDeployment, client, feePayerPrivKey);
      const effective =
        checked ??
        freshWallet.vaults.find((v) => v.index === burn.index && v.variant === burn.variant)
          ?.burnRecord ??
        null;
      const lastStatus = effective?.lastObservedStatus ?? res.status;
      setBurnedTxStatus(effective ? uiTxStatusForBurn(effective) : res.status);
      const confirmed = effective ? isBurnConfirmedOnChain(effective) : false;
      setNotice({
        kind: confirmed ? "ok" : "err",
        text: t.guard.retryBroadcastOk(
          confirmed ? "confirmed_on_chain" : lastStatus,
          res.txHash,
        ),
      });
      if (confirmed && effective && getBurnLifecycle(effective) === "confirmed_on_chain" && guardStatus?.paired) {
        await handleOpenBurnSyncQr(burn.variant, burn.index);
      }
    } catch (err) {
      setNotice({ kind: "err", text: t.guard.retryBroadcastErrorKept(String(err)) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportFrozenTxHex = (vault: VaultView) => {
    const burn = vault.burnRecord;
    if (!burn) return;
    const hex = resolveFrozenSignedTxHex(burn);
    if (!hex) {
      setNotice({ kind: "err", text: t.guard.missingFrozenTxHexErr });
      return;
    }
    const filename = `woov-signed-tx-${burn.variant}-${burn.index}-${burn.txHash.slice(2, 12)}.hex`;
    const blob = new Blob([hex + "\n"], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setNotice({ kind: "ok", text: t.guard.exportTxHexOk(filename) });
  };

  const handleCreateVault = async () => {
    if (selectedVariant === "wots-plus") {
      setNotice({ kind: "err", text: t.settings.v1CreateDisabledHint });
      return;
    }
    if (previewMode) {
      if (previewGuard.recoveryPending) {
        setNotice({ kind: "err", text: t.guard.recoveryBanner });
        return;
      }
      if (previewGuard.needsHandover) {
        setNotice({ kind: "err", text: t.guard.handoverBanner });
        return;
      }
      if (previewGuard.needsResync) {
        setNotice({ kind: "err", text: t.guard.resyncBanner });
        return;
      }
      const list = previewStore[selectedVariant] ?? [];
      const nextIdx = list.length;
      const suffix = nextIdx.toString(16).padStart(2, "0");
      const created: PreviewVaultState = {
        info: {
          index: nextIdx,
          variant: selectedVariant,
          lockArgsHex: `0x${suffix}91a47d2f0e8815b4c2619e08d37f12a7e5c0139b4f218c6e0d33a18f2b9c71`.slice(
            0,
            66,
          ),
          pkRootHex: "0xa7e5c0139b4f218c6e0d33a18f2b9c71",
          pubSeedHex: "0x3c91a47d2f0e8815b4c2619e08d37f12",
          hasSecretKey: true,
          backupConfirmed: false,
          guardBackupVerified: false,
          addressUnlocked: false,
          burnRecord: null,
        },
        address: `ckt1qrlr93daetaet5lnzj3c2mk6pjdqchqakeutv6gcc7r5keuxjk287qpreview${nextIdx}k3j3s7ke3xuypyyss29zymv0`,
        chainStatus: {
          lifecycle: "UNUSED",
          balanceShannons: 0n,
          liveCellCount: 0,
          historyTxHashes: [],
        },
        txStatus: "unknown",
      };
      setPreviewStore((prev) => ({
        ...prev,
        [selectedVariant]: [...(prev[selectedVariant] ?? []), created],
      }));
      const bumpedGuard = {
        ...previewGuard,
        revision: previewGuard.revision + 1,
        updatedAtUnix: Math.floor(Date.now() / 1000),
      };
      savePreviewGuardState(bumpedGuard);
      setPreviewGuard(bumpedGuard);
      setSelectedIndex(nextIdx);
      setNavPage("assets");
      setNotice({ kind: "ok", text: t.messages.createdVaultOk(nextIdx) });
      if (bumpedGuard.paired) {
        const { nextState, session } = await previewGetBackupQr(bumpedGuard, created.info);
        setPreviewGuard(nextState);
        setGuardCodeInput("");
        setGuardModal({ kind: "backup", session, variant: selectedVariant, index: nextIdx });
      }
      return;
    }

    if (!activeDeployment || !client) return;
    try {
      setBusyAction(t.messages.creatingVault);
      const snap = await invoke<WalletSnapshot>("create_next_vault", {
        variant: selectedVariant,
        allowLegacyV1: false,
      });
      setWallet(snap);
      const newest = snap.vaults[snap.vaults.length - 1];
      setSelectedIndex(newest.index);
      setNavPage("assets");
      await syncChain(snap, activeDeployment, client, feePayerPrivKey);
      await refreshGuardStatus();
      setNotice({ kind: "ok", text: t.messages.createdVaultOk(newest.index) });
      if (!isVaultAddressUnlocked(newest)) {
        await handleOpenBackupQr(selectedVariant, newest.index, newest);
      }
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleVaultRelay = async () => {
    if (!selectedVault) return;
    const candidate = vaultViews.find(
      (v) =>
        v.variant === "wots-c" &&
        v.index !== selectedVault.index &&
        !v.burnRecord &&
        v.chainStatus.lifecycle === "UNUSED" &&
        isVaultAddressUnlocked(v),
    );
    if (candidate) {
      setDestAddress(candidate.address);
      setSendError(null);
      return;
    }
    if (previewMode) {
      const list = previewStore["wots-c"] ?? [];
      const fallback = list.find(
        (v) =>
          v.info.index !== selectedVault.index &&
          !v.info.burnRecord &&
          v.chainStatus.lifecycle === "UNUSED" &&
          isVaultAddressUnlocked(v.info),
      );
      if (fallback) {
        setDestAddress(fallback.address);
        return;
      }
      const nextIdx = list.length;
      const addr = `ckt1qrlr93daetaet5lnzj3c2mk6pjdqchqakeutv6gcc7r5keuxjk287qrelay${nextIdx}k3j3s7ke3xuypyyss29zymv0`;
      setPreviewStore((prev) => ({
        ...prev,
        "wots-c": [
          ...prev["wots-c"],
          {
            info: {
              index: nextIdx,
              variant: "wots-c",
              lockArgsHex: `0x${nextIdx.toString(16).padStart(2, "0")}${"9a".repeat(31)}`,
              pkRootHex: `0x${"ab".repeat(16)}`,
              pubSeedHex: `0x${"cd".repeat(16)}`,
              hasSecretKey: true,
              backupConfirmed: true,
              addressUnlocked: true,
              burnRecord: null,
            },
            address: addr,
            chainStatus: {
              lifecycle: "UNUSED",
              balanceShannons: 0n,
              liveCellCount: 0,
              historyTxHashes: [],
            },
            txStatus: "unknown",
          },
        ],
      }));
      setDestAddress(addr);
      setNotice({ kind: "ok", text: t.send.vaultRelayCreated(nextIdx) });
      return;
    }
    if (!activeDeployment || !client) return;
    try {
      setBusyAction(t.messages.creatingVault);
      const snap = await invoke<WalletSnapshot>("create_next_vault", {
        variant: "wots-c",
        allowLegacyV1: false,
      });
      setWallet(snap);
      await syncChain(snap, activeDeployment, client, feePayerPrivKey);
      const newest = snap.vaults[snap.vaults.length - 1];
      const lockScript = buildVaultLockScript(newest.lockArgsHex, activeDeployment);
      const addr = vaultLockToAddress(lockScript, client);
      setDestAddress(addr);
      setNotice({ kind: "ok", text: t.send.vaultRelayCreated(newest.index) });
      if (!isVaultAddressUnlocked(newest)) {
        await handleOpenBackupQr("wots-c", newest.index, newest);
      }
    } catch (err) {
      reportSendError(String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const sendErrorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (sendError) {
      sendErrorRef.current?.scrollIntoView({ block: "nearest" });
    }
  }, [sendError]);

  const reportSendError = (text: string) => {
    setSendError(text);
    setNotice({ kind: "err", text });
  };

  const resolveAllFeeRateParam = (): number | null => {
    if (allFeeTier === "custom") {
      const n = Number.parseInt(allCustomFeeRate.trim(), 10);
      return Number.isFinite(n) && n >= 1000 ? n : null;
    }
    if (!feePolicyHint) return null;
    if (allFeeTier === "low") return feePolicyHint.lowShPerKb;
    if (allFeeTier === "high") return feePolicyHint.highShPerKb;
    return feePolicyHint.normalShPerKb;
  };

  const handlePrepareSendStep = async () => {
    if (!selectedVault || !activeDeployment) return;
    setSendError(null);
    if (!destAddress.trim()) {
      reportSendError(t.messages.enterDestErr);
      return;
    }
    if (!isVaultAddressUnlocked(selectedVault)) {
      reportSendError(t.guard.pendingBackupBanner(selectedVault.index));
      return;
    }
    if (guardStatus?.recoveryPending) {
      reportSendError(t.guard.recoveryBanner);
      return;
    }
    if (guardStatus?.needsHandover) {
      reportSendError(t.guard.handoverBanner);
      return;
    }
    if (guardStatus?.needsResync) {
      reportSendError(t.guard.resyncBanner);
      return;
    }
    if (!previewMode && sighashMode === "partial" && !hasValidFeePayer) {
      reportSendError(t.messages.partialKeyMissingErr);
      return;
    }

    const parsedFeeRate = parseWholeBigInt(partialFeeRate);
    if (sighashMode === "partial" && (parsedFeeRate === null || parsedFeeRate < 1_000n)) {
      reportSendError(t.messages.minInitFeeErr);
      return;
    }

    if (sighashMode === "all" && allFeeTier === "custom") {
      const customN = Number.parseInt(allCustomFeeRate.trim(), 10);
      if (!Number.isFinite(customN) || customN < 1000) {
        reportSendError(t.messages.minInitFeeErr);
        return;
      }
    }

    if (previewMode) {
      const digest = buildPreviewDigest(selectedVault.index, sighashMode);
      const total = selectedVault.chainStatus.balanceShannons;
      const previewPolicy: NodeFeePolicy = {
        minFeeRateShPerKb: 1000,
        minRbfRateShPerKb: 1000,
        lowShPerKb: 1000,
        normalShPerKb: 2000,
        highShPerKb: 5000,
        source: "preview",
      };
      const allRate =
        allFeeTier === "low"
          ? previewPolicy.lowShPerKb
          : allFeeTier === "high"
            ? previewPolicy.highShPerKb
            : allFeeTier === "custom"
              ? Math.max(1000, Number.parseInt(allCustomFeeRate.trim(), 10) || 2000)
              : previewPolicy.normalShPerKb;
      const fee =
        sighashMode === "partial" ? 0n : BigInt(Math.ceil((582 * allRate) / 1000));
      const out = total - fee;
      const rate = parsedFeeRate ?? 1_000n;
      const estSize = estimatePartialSponsoredTxSizeBytes({
        partialInputCount: 1,
        variant: selectedVariant,
      });
      const initFee =
        sighashMode === "partial" ? (BigInt(estSize) * rate + 999n) / 1_000n : fee;
      const destLower = destAddress.trim().toLowerCase();
      const destIsPq = [
        ...(previewStore["wots-c"] ?? []),
        ...(previewStore["wots-plus"] ?? []),
      ].some((v) => v.address.toLowerCase() === destLower);
      const dual = buildPreviewDualInspection(digest, sighashMode === "partial", 1389);
      const partialInputs =
        sighashMode === "partial"
          ? [
              {
                txHash:
                  "0x14f579c08fc022942956d53fe2b8a1c29a49e3f596c5bcaabe353013ac1a2143",
                index: 0,
                capacityShannons: total.toString(),
                outputDataHex: "0x",
              },
            ]
          : [];
      setFeePolicyHint(previewPolicy);
      setPreparedQuote({
        variant: selectedVariant,
        index: selectedVault.index,
        lockArgsHex: selectedVault.lockArgsHex,
        sighashMode,
        destination: destAddress.trim(),
        destinationIsPqVault: destIsPq,
        totalInputShannons: total.toString(),
        outputShannons: out.toString(),
        feeShannons: Number(fee),
        feeRateShPerKb: sighashMode === "all" ? allRate : Number(rate),
        sizeInBlockBytes: sighashMode === "all" ? 582 : estSize,
        txHash: digest,
        messageDigestHex: digest,
        unsignedTxBytesHex: "0x",
        partialInputs,
        feePolicy: previewPolicy,
        dualInspection: dual,
      });
      setPartialFeeQuote(
        sighashMode === "partial"
          ? { feeShannons: initFee, feeRateShannonsPerKb: rate, sizeBytes: estSize }
          : null,
      );
      setPrepared({
        tx: {} as ccc.Transaction,
        txHash: digest,
        messageDigestHex: digest,
        sighashMode,
        feeShannons: fee,
        outputShannons: out,
        groupIndices: [0],
        partialInputs,
      });
      setDualInspection(dual);
      setSendApproveCode("");
      // Monotonic 4-state gate: NEVER generate or show APPROVE QR before intent is durably locked.
      setSendApproveSession(null);
      setSendStep("confirm");
      return;
    }

    if (!client) return;
    try {
      setBusyAction(t.messages.preparingTx);
      const requestedFeeRate =
        sighashMode === "partial"
          ? Number(parsedFeeRate ?? 1_000n)
          : resolveAllFeeRateParam();
      const quote = await invoke<PreparedSweepQuote>("prepare_vault_sweep_tx", {
        variant: selectedVariant,
        index: selectedVault.index,
        destination: destAddress.trim(),
        sighashMode,
        feeRateShPerKb: requestedFeeRate,
        network: activeDeployment.network,
        rpcUrl: activeDeployment.rpcUrl,
        scriptId: scriptIdOfDeployment(activeDeployment),
      });
      setFeePolicyHint(quote.feePolicy);
      setPreparedQuote(quote);

      if (sighashMode === "partial") {
        const sponsorQuote = await planSponsoredPartialTx(client, {
          deployment: activeDeployment,
          partialInputs: quote.partialInputs,
          destinationAddress: destAddress.trim(),
          outputShannons: BigInt(quote.outputShannons),
          frozenWitnessLockHex: `0x01${"00".repeat(selectedVariant === "wots-c" ? 292 : 2176)}`,
          sponsorPrivKeyHex: feePayerPrivKey.trim(),
          fee: { feeRateShannonsPerKb: parsedFeeRate ?? 1_000n },
        });
        setPartialFeeQuote({
          feeShannons: sponsorQuote.feeShannons,
          feeRateShannonsPerKb: sponsorQuote.effectiveFeeRateShannonsPerKb,
          sizeBytes: sponsorQuote.sizeBytes,
        });
      } else {
        setPartialFeeQuote(null);
      }
      setSendApproveCode("");
      // Monotonic 4-state gate: wait until user explicitly locks intent before issuing APPROVE QR.
      setSendApproveSession(null);
      setPrepared({
        tx: {} as ccc.Transaction,
        txHash: quote.txHash,
        messageDigestHex: quote.messageDigestHex,
        sighashMode: quote.sighashMode,
        feeShannons: BigInt(quote.feeShannons),
        outputShannons: BigInt(quote.outputShannons),
        groupIndices: quote.partialInputs.map((_, i) => i),
        partialInputs: quote.partialInputs,
      });
      setDualInspection(quote.dualInspection);
      setSendStep("confirm");
    } catch (err) {
      reportSendError(String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const openLockedIntentSendSheet = async (vault: VaultView) => {
    const intent = vault.lockedIntent;
    if (!intent || !activeDeployment) return;
    setSendError(null);
    setDestAddress(intent.destination);
    setSighashMode(intent.sighashMode);
    setSendApproveCode("");
    const dual = buildPreviewDualInspection(
      intent.messageDigestHex,
      intent.sighashMode === "partial",
      1389,
    );
    const estSize =
      intent.sighashMode === "partial"
        ? estimatePartialSponsoredTxSizeBytes({
            partialInputCount: Math.max(1, intent.lockedInputs.length),
            variant: vault.variant,
          })
        : intent.sizeInBlockBytes;
    const rateBig = parseWholeBigInt(partialFeeRate) ?? BigInt(intent.feeRateShPerKb || 1000);
    setPreparedQuote({
      variant: vault.variant,
      index: vault.index,
      lockArgsHex: vault.lockArgsHex,
      sighashMode: intent.sighashMode,
      destination: intent.destination,
      destinationIsPqVault: intent.destinationIsPqVault,
      totalInputShannons: intent.totalInputShannons,
      outputShannons: intent.outputShannons,
      feeShannons: intent.feeShannons,
      feeRateShPerKb: intent.feeRateShPerKb,
      sizeInBlockBytes: intent.sizeInBlockBytes,
      txHash: intent.txHash,
      messageDigestHex: intent.messageDigestHex,
      unsignedTxBytesHex: intent.unsignedTxBytesHex,
      partialInputs: intent.lockedInputs,
      feePolicy: feePolicyHint ?? {
        minFeeRateShPerKb: 1000,
        minRbfRateShPerKb: 1000,
        lowShPerKb: 1000,
        normalShPerKb: Math.max(1000, intent.feeRateShPerKb),
        highShPerKb: Math.max(2000, intent.feeRateShPerKb),
        source: "locked-intent",
      },
      dualInspection: dual,
    });
    setPrepared({
      tx: {} as ccc.Transaction,
      txHash: intent.txHash,
      messageDigestHex: intent.messageDigestHex,
      sighashMode: intent.sighashMode,
      feeShannons: BigInt(intent.feeShannons),
      outputShannons: BigInt(intent.outputShannons),
      groupIndices: intent.lockedInputs.map((_, i) => i),
      partialInputs: intent.lockedInputs,
    });
    setDualInspection(dual);
    if (intent.sighashMode === "partial") {
      const savedSponsorFee = intent.quotedSponsorFeeShannons
        ? BigInt(intent.quotedSponsorFeeShannons)
        : (BigInt(estSize) * rateBig + 999n) / 1_000n;
      setPartialFeeQuote({
        feeShannons: savedSponsorFee,
        feeRateShannonsPerKb: rateBig,
        sizeBytes: estSize,
      });
    } else {
      setPartialFeeQuote(null);
    }
    setSendStep("confirm");
    setActiveSheet("send");

    if (previewMode) {
      if (previewGuard.paired) {
        const displayFee =
          intent.sighashMode === "partial"
            ? (intent.quotedSponsorFeeShannons ?? ((BigInt(estSize) * rateBig + 999n) / 1_000n).toString())
            : String(intent.feeShannons);
        const approveSession = await previewBuildApproveQr(
          previewGuard,
          vault,
          intent.messageDigestHex,
          intent.sighashMode,
          intent.destination,
          intent.outputShannons,
          displayFee,
        );
        setSendApproveSession(approveSession);
      } else {
        setSendApproveSession(null);
      }
      return;
    }

    if (guardStatus?.paired) {
      try {
        setBusyAction(t.messages.preparingTx);
        const approveSession = await invoke<GuardQrSession>("get_sign_approval_qr", {
          variant: vault.variant,
          index: vault.index,
          destination: intent.destination,
          sighashMode: intent.sighashMode,
          rpcUrl: activeDeployment.rpcUrl,
          network: activeDeployment.network,
          feeRateShPerKb: intent.feeRateShPerKb,
          expectedFeeShannons:
            intent.sighashMode === "partial"
              ? (intent.quotedSponsorFeeShannons ?? "0")
              : String(intent.feeShannons),
          scriptId: scriptIdOfDeployment(activeDeployment),
        });
        setSendApproveSession(approveSession);
      } catch (err) {
        reportSendError(String(err));
      } finally {
        setBusyAction(null);
      }
    } else {
      setSendApproveSession(null);
    }
  };

  const handleLockSweepIntent = async () => {
    if (!selectedVault || !prepared || !preparedQuote || !activeDeployment) return;
    setSendError(null);
    const quoteFeeStr =
      prepared.sighashMode === "partial"
        ? (partialFeeQuote?.feeShannons ?? 0n).toString()
        : String(preparedQuote.feeShannons);

    if (previewMode) {
      const intent: LockedSweepIntent = {
        network: activeDeployment.network,
        scriptId: scriptIdOfDeployment(activeDeployment),
        destination: preparedQuote.destination,
        destinationIsPqVault: preparedQuote.destinationIsPqVault,
        sighashMode: preparedQuote.sighashMode,
        lockedInputs: preparedQuote.partialInputs,
        totalInputShannons: preparedQuote.totalInputShannons,
        outputShannons: preparedQuote.outputShannons,
        feeShannons: preparedQuote.feeShannons,
        feeRateShPerKb: preparedQuote.feeRateShPerKb,
        quotedSponsorFeeShannons:
          preparedQuote.sighashMode === "partial" ? quoteFeeStr : null,
        sizeInBlockBytes: preparedQuote.sizeInBlockBytes,
        unsignedTxBytesHex: preparedQuote.unsignedTxBytesHex,
        txHash: preparedQuote.txHash,
        messageDigestHex: preparedQuote.messageDigestHex,
        lockedAtUnix: Math.floor(Date.now() / 1000),
      };
      savePreviewLockedIntent(selectedVariant, selectedVault.index, intent);
      setPreviewStore((prev) => ({
        ...prev,
        [selectedVariant]: prev[selectedVariant].map((item) =>
          item.info.index === selectedVault.index
            ? { ...item, info: { ...item.info, lockedIntent: intent } }
            : item,
        ),
      }));
      setSendApproveCode("");
      if (previewGuard.paired) {
        const approveSession = await previewBuildApproveQr(
          previewGuard,
          selectedVault,
          intent.messageDigestHex,
          intent.sighashMode,
          intent.destination,
          intent.outputShannons,
          quoteFeeStr,
        );
        setSendApproveSession(approveSession);
      }
      return;
    }

    if (!client) return;
    try {
      setBusyAction(t.messages.preparingTx);
      const res = await invoke<LockSweepIntentResult>("lock_vault_sweep_intent", {
        variant: selectedVariant,
        index: selectedVault.index,
        destination: preparedQuote.destination,
        sighashMode: preparedQuote.sighashMode,
        feeRateShPerKb: preparedQuote.feeRateShPerKb,
        expectedMessageDigestHex: preparedQuote.messageDigestHex,
        expectedOutputShannons: preparedQuote.outputShannons,
        expectedFeeShannons: preparedQuote.feeShannons,
        quotedSponsorFeeShannons:
          preparedQuote.sighashMode === "partial" ? quoteFeeStr : null,
        lockedInputs: preparedQuote.partialInputs,
        network: activeDeployment.network,
        rpcUrl: activeDeployment.rpcUrl,
        scriptId: scriptIdOfDeployment(activeDeployment),
      });
      setWallet(res.wallet);
      setVaultViews((prev) =>
        prev.map((v) =>
          v.variant === selectedVariant && v.index === selectedVault.index
            ? { ...v, lockedIntent: res.lockedIntent }
            : v,
        ),
      );
      setSendApproveCode("");
      setSendApproveSession(res.approveSession);
      await refreshGuardStatus();
    } catch (err) {
      reportSendError(String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRequoteLockedPartialFee = async (rateStr: string) => {
    setPartialFeeRate(rateStr);
    const parsedRate = parseWholeBigInt(rateStr);
    if (!selectedVault?.lockedIntent || !parsedRate || parsedRate < 1_000n) return;
    const intent = selectedVault.lockedIntent;
    if (intent.sighashMode !== "partial") return;
    if (previewMode) {
      const estSize = estimatePartialSponsoredTxSizeBytes({
        partialInputCount: Math.max(1, intent.lockedInputs.length),
        variant: selectedVariant,
      });
      setPartialFeeQuote({
        feeShannons: (BigInt(estSize) * parsedRate + 999n) / 1_000n,
        feeRateShannonsPerKb: parsedRate,
        sizeBytes: estSize,
      });
      return;
    }
    if (!client || !activeDeployment || !hasValidFeePayer) return;
    try {
      const sponsorQuote = await planSponsoredPartialTx(client, {
        deployment: activeDeployment,
        partialInputs: intent.lockedInputs,
        destinationAddress: intent.destination,
        outputShannons: BigInt(intent.outputShannons),
        frozenWitnessLockHex: `0x01${"00".repeat(selectedVariant === "wots-c" ? 292 : 2176)}`,
        sponsorPrivKeyHex: feePayerPrivKey.trim(),
        fee: { feeRateShannonsPerKb: parsedRate },
      });
      setPartialFeeQuote({
        feeShannons: sponsorQuote.feeShannons,
        feeRateShannonsPerKb: sponsorQuote.effectiveFeeRateShannonsPerKb,
        sizeBytes: sponsorQuote.sizeBytes,
      });
    } catch (err) {
      reportSendError(String(err));
    }
  };

  const handleConfirmSignAndSend = async () => {
    if (!selectedVault || !prepared || !activeDeployment) return;
    setSendError(null);
    if (selectedVault.chainStatus.lifecycle === "BURNED" || selectedVault.burnRecord) {
      reportSendError(t.messages.vaultBurnedErr);
      return;
    }

    if (previewMode) {
      if (previewGuard.paired) {
        const cleanCode = normalizeGuardCodeInput(sendApproveCode);
        if (!previewGuard.activePairingSecretHex || !/^\d{6}$/.test(cleanCode)) {
          reportSendError(t.guard.sendApproveRequiredHint);
          return;
        }
        const ok = await verifyGuardCode6(
          previewGuard.activePairingSecretHex,
          "APPROVE",
          previewGuard.deviceId,
          selectedVault.lockArgsHex.toLowerCase(),
          prepared.messageDigestHex.toLowerCase(),
          cleanCode,
        );
        if (!ok) {
          reportSendError(t.guard.sendApproveInvalidCodeErr);
          return;
        }
      }

      const initFee = Number(partialFeeQuote?.feeShannons ?? 0n);
      const isPartial = prepared.sighashMode === "partial";
      const simTxHash = isPartial
        ? "0x36e39815cad7c5bd7e265939aa7e3dfc60a428a790f89463a3264a90dbe19da7"
        : "0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8";
      const witnessBytes =
        selectedVariant === "wots-c" ? (isPartial ? 293 : 292) : isPartial ? 2177 : 2176;
      const burnRecord: BurnRecord = {
        index: selectedVault.index,
        messageDigestHex: prepared.messageDigestHex,
        txHash: simTxHash,
        destination: destAddress.trim(),
        cycles: isPartial ? 11_444_597 : 9_793_226,
        witnessBytes,
        signedAtUnix: Math.floor(Date.now() / 1000),
        variant: selectedVariant,
        sighashMode: prepared.sighashMode,
        witnessLockHex: `0x${isPartial ? "01" : ""}${"ab".repeat(selectedVariant === "wots-c" ? 292 : 2176)}`,
        ctr: selectedVariant === "wots-c" ? 1389 : null,
        bumpCount: 0,
        lastFeeShannons: isPartial ? initFee : Number(prepared.feeShannons),
        partialInputs: prepared.partialInputs,
        partialOutputShannons: isPartial ? prepared.outputShannons.toString() : null,
        burnSyncedToGuard: !previewGuard.paired,
        lifecycle: isPartial ? "rpc_accepted_pending" : "confirmed_on_chain",
        lastObservedStatus: isPartial ? "pending" : "committed",
        confirmations: isPartial ? null : 6,
        broadcastCompleted: !isPartial,
      };
      clearPreviewLockedIntent(selectedVariant, selectedVault.index);
      const updatedVaultInfo: VaultInfo = {
        ...selectedVault,
        hasSecretKey: false,
        lockedIntent: null,
        burnRecord,
      };
      setPreviewStore((prev) => ({
        ...prev,
        [selectedVariant]: prev[selectedVariant].map((item) =>
          item.info.index === selectedVault.index
            ? {
                ...item,
                info: { ...item.info, hasSecretKey: false, lockedIntent: null, burnRecord },
                chainStatus: {
                  lifecycle: "BURNED",
                  balanceShannons: 0n,
                  liveCellCount: 0,
                  historyTxHashes: [simTxHash],
                },
                txStatus: isPartial ? "pending" : "committed",
              }
            : item,
        ),
      }));
      const nextGuard = {
        ...previewGuard,
        revision: previewGuard.revision + 1,
        updatedAtUnix: Math.floor(Date.now() / 1000),
      };
      savePreviewGuardState(nextGuard);
      setPreviewGuard(nextGuard);
      setPrepared(null);
      setSendApproveSession(null);
      setSendApproveCode("");
      setActiveSheet("none");
      setSendStep("form");
      setNotice({
        kind: "ok",
        text: isPartial
          ? t.messages.broadcastPreviewPartialOk(witnessBytes)
          : t.messages.broadcastPreviewCommittedOk(simTxHash),
      });
      if (nextGuard.paired && !isPartial) {
        const burnSession = await previewBuildBurnQr(nextGuard, updatedVaultInfo);
        setGuardCodeInput("");
        setGuardModal({
          kind: "burn",
          session: burnSession,
          variant: selectedVariant,
          index: selectedVault.index,
        });
      }
      return;
    }

    if (!client || !preparedQuote) return;

    let keyAlreadyBurned = false;
    try {
      const feeRateBigInt = parseWholeBigInt(partialFeeRate) ?? 1_000n;
      const plannedInitFee = partialFeeQuote?.feeShannons ?? null;
      if (prepared.sighashMode === "partial") {
        if (!hasValidFeePayer) {
          reportSendError(t.messages.partialKeyMissingErr);
          return;
        }
        if (feeRateBigInt < 1_000n || plannedInitFee === null || plannedInitFee < 1_000n) {
          reportSendError(t.messages.minInitFeeErr);
          return;
        }
      }
      if (guardStatus?.paired && !/^\d{6}$/.test(normalizeGuardCodeInput(sendApproveCode))) {
        reportSendError(t.guard.sendApproveRequiredHint);
        return;
      }

      let sponsorSignedTxBytesHex: string | null = null;
      if (prepared.sighashMode === "partial" && plannedInitFee !== null) {
        // Build & Sponsor-sign tx with dummy placeholder witness BEFORE calling Rust precheck/burn.
        const dummySigned = await signSponsoredPartialWithDummyWitness(client, {
          deployment: activeDeployment,
          partialInputs: preparedQuote.partialInputs,
          destinationAddress: destAddress.trim(),
          outputShannons: BigInt(preparedQuote.outputShannons),
          frozenWitnessLockHex: `0x01${"00".repeat(selectedVariant === "wots-c" ? 292 : 2176)}`,
          sponsorPrivKeyHex: feePayerPrivKey.trim(),
          fee: { feeRateShannonsPerKb: feeRateBigInt },
        });
        try {
          assertApprovedPartialFeeUnchanged(plannedInitFee, dummySigned.plan.feeShannons);
        } catch {
          setPartialFeeQuote(null);
          setSendStep("form");
          reportSendError(
            t.messages.partialFeeChangedErr(
              plannedInitFee.toLocaleString(),
              dummySigned.plan.feeShannons.toLocaleString(),
            ),
          );
          return;
        }
        sponsorSignedTxBytesHex = dummySigned.signedTxBytesHex;
      }

      // Rust rebuilds/verifies invariants, signs in RAM, runs `estimate_cycles` + `test_tx_pool_accept`
      // BEFORE wiping `sk_seed`, and atomically commits `signedTxBytesHex`!
      setBusyAction(t.messages.signingAndBurning(selectedVault.index));
      const signRes = await invoke<SignVaultResult>("sign_and_precheck_vault_tx", {
        variant: selectedVariant,
        index: selectedVault.index,
        destination: destAddress.trim(),
        sighashMode: prepared.sighashMode,
        feeRateShPerKb:
          prepared.sighashMode === "partial"
            ? Number(feeRateBigInt)
            : preparedQuote.feeRateShPerKb,
        expectedMessageDigestHex: preparedQuote.messageDigestHex,
        expectedOutputShannons: preparedQuote.outputShannons,
        expectedFeeShannons:
          prepared.sighashMode === "partial"
            ? Number(plannedInitFee ?? 0n)
            : preparedQuote.feeShannons,
        sponsorSignedTxBytesHex,
        approvalSessionId: sendApproveSession?.sessionId ?? null,
        guardApprovalCode: guardStatus?.paired ? normalizeGuardCodeInput(sendApproveCode) : null,
        network: activeDeployment.network,
        rpcUrl: activeDeployment.rpcUrl,
        scriptId: scriptIdOfDeployment(activeDeployment),
      });
      keyAlreadyBurned = true;

      const finalSignedHex = signRes.signedTxBytesHex ?? signRes.burnRecord.signedTxBytesHex;
      if (!finalSignedHex) {
        throw new Error("Backend returned burn record without signedTxBytesHex");
      }

      const recordAndCheckChain = async (
        txHash: string,
        cycles: number | null,
        feeShannons: number,
        waitedStatus: TxOnChainStatus,
      ) => {
        await invoke("update_burn_receipt", {
          variant: selectedVariant,
          index: selectedVault.index,
          txHash,
          cycles,
          feeShannons,
          incrementBump: false,
          broadcastOutcome:
            waitedStatus === "rejected"
              ? "rejected"
              : waitedStatus === "unknown"
                ? "unknown"
                : waitedStatus === "pending" || waitedStatus === "proposed"
                  ? "pending_timeout"
                  : "rpc_accepted",
        });
        try {
          return await invoke<BurnRecord>("check_burn_tx_status", {
            variant: selectedVariant,
            index: selectedVault.index,
            rpcUrl: activeDeployment.rpcUrl,
          });
        } catch {
          const snap = await invoke<WalletSnapshot>("load_wallet", {
            variant: selectedVariant,
          });
          const stored = snap.vaults.find((v) => v.index === selectedVault.index)?.burnRecord;
          return {
            ...(stored ?? signRes.burnRecord),
            lifecycle: "rpc_accepted_pending" as const,
            lastObservedStatus: stored?.lastObservedStatus ?? "rpc_accepted",
            txHash,
            cycles,
          };
        }
      };

      const finishAfterSend = async (
        checked: BurnRecord,
        txHash: string,
        cycles: number | null,
      ) => {
        const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
          variant: selectedVariant,
        });
        setWallet(freshWallet);
        await syncChain(freshWallet, activeDeployment, client, feePayerPrivKey);
        await refreshGuardStatus();
        setBurnedTxStatus(uiTxStatusForBurn(checked));
        setPrepared(null);
        setPreparedQuote(null);
        setSendApproveSession(null);
        setSendApproveCode("");
        setActiveSheet("none");
        setSendStep("form");
        const confirmed = isBurnConfirmedOnChain(checked);
        setNotice({
          kind: confirmed ? "ok" : "err",
          text: t.messages.broadcastOk(
            confirmed ? "confirmed_on_chain" : (checked.lastObservedStatus ?? "pending"),
            txHash,
            cycles?.toLocaleString() ?? "?",
          ),
        });
        if (confirmed && getBurnLifecycle(checked) === "confirmed_on_chain" && guardStatus?.paired) {
          await handleOpenBurnSyncQr(selectedVariant, selectedVault.index);
        }
      };

      const isPartial = prepared.sighashMode === "partial";
      setBusyAction(isPartial ? t.messages.broadcastingPartial : t.messages.waitingCommit);
      const timeoutMs = activeDeployment.network === "testnet" ? 180_000 : 30_000;
      try {
        const broadcastRes = await broadcastFrozenSignedTxHex(
          client,
          finalSignedHex,
          !isPartial,
          timeoutMs,
        );
        const effCycles = broadcastRes.cycles ?? signRes.cycles ?? signRes.burnRecord.cycles ?? null;
        const checked = await recordAndCheckChain(
          broadcastRes.txHash,
          effCycles,
          isPartial ? Number(plannedInitFee ?? 0n) : preparedQuote.feeShannons,
          isPartial ? "pending" : broadcastRes.status,
        );
        await finishAfterSend(checked, broadcastRes.txHash, effCycles);
      } catch (sendErr) {
        await invoke("update_burn_receipt", {
          variant: selectedVariant,
          index: selectedVault.index,
          txHash: signRes.burnRecord.txHash,
          incrementBump: false,
          broadcastOutcome: "rpc_error",
        }).catch(() => {});
        throw sendErr;
      }
    } catch (err) {
      const freshStatus = await invoke<KeystoreStatus>("get_keystore_status").catch(() => null);
      if (freshStatus) {
        setKeystoreStatus(freshStatus);
        if (!freshStatus.unlocked) {
          setWallet(null);
          setVaultViews([]);
          setPrepared(null);
        }
      }
      const freshWallet = freshStatus && !freshStatus.unlocked ? null : await invoke<WalletSnapshot>("load_wallet", {
        variant: selectedVariant,
      }).catch(() => null);
      if (freshWallet && activeDeployment && client) {
        setWallet(freshWallet);
        await syncChain(freshWallet, activeDeployment, client, feePayerPrivKey).catch(() => {});
      }
      await refreshGuardStatus();
      const rawErr = String(err);
      if (keyAlreadyBurned) {
        reportSendError(t.messages.postSignBroadcastError(rawErr));
        return;
      }
      reportSendError(
        rawErr.includes("invalid 6-digit APPROVE confirmation code")
          ? t.guard.sendApproveInvalidCodeErr
          : rawErr,
      );
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmBumpFee = async () => {
    const burn = speedupTarget ?? selectedVault?.burnRecord;
    if (!burn) return;

    const parsedBumpFee = parseWholeBigInt(bumpFeeInput);
    const feeShannons = parsedBumpFee ?? 0n;
    const currentFee = BigInt(burn.lastFeeShannons ?? 0);
    if (parsedBumpFee === null || feeShannons < 1_000n) {
      setNotice({ kind: "err", text: t.messages.invalidFeeInputErr });
      return;
    }
    if (feeShannons <= currentFee) {
      setNotice({
        kind: "err",
        text: t.messages.newFeeTooLowErr(feeShannons.toLocaleString(), currentFee.toLocaleString()),
      });
      return;
    }

    if (previewMode) {
      const bumpedHash = "0x8ba362b1ba3768b1f180e82c57e4a6ab4a5722f9ff7b13031adc56977eeadee0";
      const nextStatus: TxOnChainStatus = feeShannons >= 500_000n ? "committed" : "pending";
      setPreviewStore((prev) => ({
        ...prev,
        [burn.variant]: prev[burn.variant].map((item) =>
          item.info.index === burn.index && item.info.burnRecord
            ? {
                ...item,
                info: {
                  ...item.info,
                  burnRecord: {
                    ...item.info.burnRecord,
                    txHash: bumpedHash,
                    cycles: 11_452_227,
                    lastFeeShannons: Number(feeShannons),
                    bumpCount: item.info.burnRecord.bumpCount + 1,
                  },
                },
                txStatus: nextStatus,
              }
            : item,
        ),
      }));
      setActiveSheet("none");
      setSpeedupTarget(null);
      setNotice({
        kind: "ok",
        text: t.messages.previewBumpOk(
          nextStatus,
          burn.witnessBytes,
          feeShannons.toLocaleString(),
        ),
      });
      return;
    }

    if (!client || !activeDeployment) return;
    if (!hasValidFeePayer) {
      setNotice({ kind: "err", text: t.messages.partialKeyMissingErr });
      return;
    }
    if (!burn.witnessLockHex || !burn.partialOutputShannons || burn.partialInputs.length === 0) {
      setNotice({ kind: "err", text: t.messages.missingPartialPayloadErr });
      return;
    }

    try {
      setBusyAction(t.messages.bumpingFeeBusy(feeShannons.toLocaleString()));
      const res = await broadcastSponsoredPartialTx(
        client,
        {
          deployment: activeDeployment,
          partialInputs: burn.partialInputs,
          destinationAddress: burn.destination,
          outputShannons: BigInt(burn.partialOutputShannons),
          frozenWitnessLockHex: burn.witnessLockHex,
          sponsorPrivKeyHex: feePayerPrivKey.trim(),
          fee: {
            targetFeeShannons: feeShannons,
            replaceTxHash: burn.txHash || undefined,
            excludeTxHashes: burn.txHash ? [burn.txHash] : [],
          },
        },
        {
          beforeSend: async (signedTxBytesHex) => {
            await invoke("update_burn_receipt", {
              variant: burn.variant,
              index: burn.index,
              txHash: burn.txHash,
              incrementBump: true, // permits replacing the previous sponsor tx bytes
              signedTxBytesHex,
            });
          },
        },
      );

      await invoke("update_burn_receipt", {
        variant: burn.variant,
        index: burn.index,
        txHash: res.txHash,
        cycles: res.cycles,
        feeShannons: Number(res.feeShannons),
        incrementBump: false,
        broadcastOutcome: "rpc_accepted",
      });

      const checked = await invoke<BurnRecord>("check_burn_tx_status", {
        variant: burn.variant,
        index: burn.index,
        rpcUrl: activeDeployment.rpcUrl,
      });
      const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
        variant: selectedVariant,
      });
      setWallet(freshWallet);
      await syncChain(freshWallet, activeDeployment, client, feePayerPrivKey);
      const latestSt = uiTxStatusForBurn(checked);
      setBurnedTxStatus(latestSt);
      setActiveSheet("none");
      setSpeedupTarget(null);
      setNotice({
        kind: "ok",
        text:
          res.rbfMode === "no-pool-conflict"
            ? t.messages.bumpNoPoolConflictOk(
                res.feeShannons.toLocaleString(),
                res.feeRateShannonsPerKb.toLocaleString(),
              )
            : t.messages.bumpSuccessOk(
                latestSt,
                res.txHash,
                res.cycles?.toLocaleString() ?? "?",
                res.feeShannons.toLocaleString(),
                res.feeRateShannonsPerKb.toLocaleString(),
              ),
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateKeystore = async () => {
    if (authPassphrase.length < 12) {
      setNotice({ kind: "err", text: t.auth.passphraseTooShort });
      return;
    }
    const passErr = validateNewPassphraseClient(authPassphrase);
    if (passErr) {
      setNotice({ kind: "err", text: passErr });
      return;
    }
    if (authPassphrase !== authConfirmPass) {
      setNotice({ kind: "err", text: t.auth.passphraseMismatch });
      return;
    }
    try {
      setBusyAction(t.auth.creatingBusy);
      const st = await invoke<KeystoreStatus>("create_keystore", { passphrase: authPassphrase });
      setKeystoreStatus(st);
      setAuthPassphrase("");
      setAuthConfirmPass("");
      setNotice({ kind: "ok", text: t.auth.createdOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleUnlockKeystore = async () => {
    if (!authPassphrase) return;
    try {
      setBusyAction(t.auth.unlockingBusy);
      const st = await invoke<KeystoreStatus>("unlock_keystore", { passphrase: authPassphrase });
      setKeystoreStatus(st);
      setAuthPassphrase("");
      setNotice({ kind: "ok", text: t.auth.unlockedOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleLockKeystore = async () => {
    if (previewMode) return;
    try {
      const st = await invoke<KeystoreStatus>("lock_keystore");
      setKeystoreStatus(st);
      setWallet(null);
      setVaultViews([]);
      setPrepared(null);
      setDualInspection(null);
      setActiveSheet("none");
      setImportModalOpen(false);
      setNotice({ kind: "ok", text: t.auth.lockedOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    }
  };

  const handleExportBackup = async () => {
    const filename = `woov-backup-${new Date().toISOString().slice(0, 10)}.woov`;
    const payload = previewMode
      ? JSON.stringify(previewGuard.baseEnvelope, null,
          2,
        )
      : await invoke<string>("export_encrypted_backup").catch((err) => {
          setNotice({ kind: "err", text: String(err) });
          return null;
        });
    if (!payload) return;
    const blob = new Blob([payload], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setNotice({ kind: "ok", text: t.messages.backupExportedOk(filename) });
  };

  const handleBackupFileSelected = (
    e: ChangeEvent<HTMLInputElement>,
    target: "auth" | "modal",
  ) => {
    const file = e.target.files?.[0];
    if (!file) return;
    void file.text().then((text) => {
      if (target === "auth") setAuthBackupJson(text);
      else setImportBackupJson(text);
    });
    e.target.value = "";
  };

  const handleImportBackup = async (rawJson: string, pass: string, fromModal: boolean) => {
    if (!rawJson.trim()) {
      setNotice({ kind: "err", text: t.auth.missingBackupErr });
      return;
    }
    if (!pass) {
      setNotice({ kind: "err", text: t.auth.passphraseTooShort });
      return;
    }
    if (previewMode) return;
    const localPass = fromModal ? null : (importLocalPass || null);
    if (!fromModal && keystoreStatus?.initialized && !localPass) {
      setNotice({ kind: "err", text: t.auth.missingLocalPassErr });
      return;
    }
    try {
      setBusyAction(t.auth.importingBusy);
      const res = await invoke<ImportBackupResult>("import_encrypted_backup", {
        backupJson: rawJson,
        passphrase: pass,
        localPassphrase: localPass,
      });
      setKeystoreStatus({
        initialized: res.initialized,
        unlocked: res.unlocked,
        keystorePath: res.keystorePath,
      });
      setAuthBackupJson("");
      setAuthPassphrase("");
      setImportBackupJson("");
      setImportBackupPass("");
      setImportLocalPass("");
      setAuthTab("main");
      if (fromModal) {
        setImportModalOpen(false);
        // Post-commit UI/chain refresh must never overwrite a committed import with an error toast.
        try {
          const snap = await invoke<WalletSnapshot>("load_wallet", { variant: selectedVariant });
          setWallet(snap);
          if (!snap.vaults.some((v) => v.index === selectedIndex)) {
            setSelectedIndex(snap.vaults[0]?.index ?? 0);
          }
          if (activeDeployment && client) {
            await syncChain(snap, activeDeployment, client, feePayerPrivKey);
          }
        } catch {
          // Import is already committed in Rust; chain view refreshes on next reload.
        }
      }
      await refreshGuardStatus();
      const freshGs = await invoke<GuardStatus>("get_guard_status").catch(() => null);
      void runChainSafetyRef.current();
      const text =
        res.mode === "restored"
          ? t.auth.importRestoredOk(res.addedCount, res.quarantinedCount)
          : t.auth.importMergedOk(
              res.addedCount,
              res.alreadyPresentCount,
              res.localOnlyUnburnedPreserved,
              res.burnAppliedCount,
              res.quarantinedCount,
              res.preImportBackupPath != null,
            );
      const pairHint =
        res.mode === "merged" && res.addedCount > 0 && (((freshGs ?? guardStatus)?.paired) || (freshGs ?? guardStatus)?.needsHandover)
          ? ` ${t.auth.importMergedPairHint}`
          : "";
      setNotice({ kind: "ok", text: `${text}${pairHint}` });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
      // Import may have failed after a post-rename fsync uncertainty and locked the Rust session;
      // sync real backend lock state so UI never shows an unlocked view for a locked session.
      const st = await invoke<KeystoreStatus>("get_keystore_status").catch(() => null);
      if (st) {
        setKeystoreStatus(st);
        if (!st.unlocked) {
          setWallet(null);
          setVaultViews([]);
          setPrepared(null);
        }
      }
    } finally {
      setBusyAction(null);
    }
  };

  const handleChangePassphrase = async () => {
    if (previewMode) return;
    if (newPassInput.length < 12) {
      setNotice({ kind: "err", text: t.auth.passphraseTooShort });
      return;
    }
    const passErr = validateNewPassphraseClient(newPassInput);
    if (passErr) {
      setNotice({ kind: "err", text: passErr });
      return;
    }
    if (newPassInput !== confirmNewPassInput) {
      setNotice({ kind: "err", text: t.auth.passphraseMismatch });
      return;
    }
    try {
      setBusyAction(t.messages.changingPassBusy);
      await invoke("change_passphrase", {
        currentPassphrase: currPassInput,
        newPassphrase: newPassInput,
      });
      setCurrPassInput("");
      setNewPassInput("");
      setConfirmNewPassInput("");
      await refreshGuardStatus();
      setNotice({ kind: "ok", text: t.messages.passChangedOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const openInspectorForVault = (index: number, digestHex?: string, partial = false) => {
    setSelectedIndex(index);
    setNavPage("inspector");
    const targetDigest = digestHex || FALLBACK_SAMPLE_DIGEST;
    if (previewMode) {
      setDualInspection(buildPreviewDualInspection(targetDigest, partial, 1389));
      return;
    }
    void invoke<DualChainInspection>("inspect_dual_chains", {
      variant: selectedVariant,
      index,
      messageDigestHex: targetDigest,
      partial,
    })
      .then(setDualInspection)
      .catch(() => {});
  };

  const openSpeedupFor = (record: BurnRecord) => {
    setSpeedupTarget(record);
    const nextSuggested = Math.max((record.lastFeeShannons ?? 2000) * 10, 50_000);
    setBumpFeeInput(String(nextSuggested));
    setActiveSheet("speedup");
  };

  const navigateToSettingsFromSheet = () => {
    setActiveSheet("none");
    setSendStep("form");
    setSpeedupTarget(null);
    setNavPage("settings");
  };

  const copyHeroAddress = () => {
    if (!selectedVault) return;
    void navigator.clipboard?.writeText(selectedVault.address);
    setCopiedHeroAddr(true);
    setTimeout(() => setCopiedHeroAddr(false), 1500);
  };

  const explorerTxUrl = (txHash: string) => {
    if (!activeDeployment?.explorerTxBaseUrl) return null;
    return `${activeDeployment.explorerTxBaseUrl}${txHash}`;
  };

  const openExternalUrl = (url: string | null) => {
    if (!url) return;
    if (previewMode) {
      window.open(url, "_blank", "noopener,noreferrer");
      return;
    }
    void invoke("open_external_url", { url }).catch((err) => {
      setNotice({ kind: "err", text: String(err) });
    });
  };

  const describeStatusLabel = (record: BurnRecord): string => {
    const lc = getBurnLifecycle(record);
    const obs = record.lastObservedStatus;
    return obs ? `${lc} / ${obs}` : lc;
  };

  const canSpeedupSelected = Boolean(
    selectedVault?.burnRecord &&
      selectedVault.burnRecord.sighashMode === "partial" &&
      selectedVault.burnRecord.witnessLockHex &&
      selectedVault.burnRecord.partialInputs.length > 0 &&
      !isBurnConfirmedOnChain(selectedVault.burnRecord) &&
      burnedTxStatus !== "committed",
  );

  const selectedBadge = (() => {
    if (!selectedVault) return { cls: "ok-badge-unused", label: "" };
    if (selectedVault.chainStatus.lifecycle === "FUNDED") {
      return { cls: "ok-badge-funded", label: t.badge.funded };
    }
    if (selectedVault.chainStatus.lifecycle === "UNUSED") {
      return { cls: "ok-badge-unused", label: t.badge.unused };
    }
    if (!selectedVault.burnRecord || !isBurnConfirmedOnChain(selectedVault.burnRecord)) {
      return { cls: "ok-badge-pending", label: t.badge.pending };
    }
    return { cls: "ok-badge-burned", label: t.badge.burned };
  })();

  const missingFeePayerForSend = !previewMode && sighashMode === "partial" && !hasValidFeePayer;
  const missingFeePayerForSpeedup = !previewMode && !hasValidFeePayer;

  // ==================== Passphrase Lock / First-Run Onboarding Gate ====================
  if (!previewMode && (!keystoreStatus || !keystoreStatus.unlocked)) {
    const initialized = Boolean(keystoreStatus?.initialized);
    return (
      <div className="woov-auth-wrap">
        <div className="woov-auth-card">
          {notice && (
            <div className={`ok-toast ${notice.kind === "err" ? "ok-toast-err" : "ok-toast-ok"}`}>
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

          {busyAction && <div className="ok-busy">{busyAction}</div>}

          <div className="woov-auth-top">
            <div className="ok-brand-left">
              <div className="ok-logo" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none">
                  <path
                    d="M12 2.5L20 7V17L12 21.5L4 17V7L12 2.5Z"
                    stroke="currentColor"
                    strokeWidth="2.1"
                  />
                  <circle cx="12" cy="12" r="2.8" fill="currentColor" />
                </svg>
              </div>
              <div>
                <div className="ok-brand-name">WOOV</div>
                <div className="ok-row-sub">{t.auth.brandSubtitle}</div>
              </div>
            </div>

            <button
              type="button"
              className="ok-lang-pill"
              onClick={() => setLocale((l) => (l === "en" ? "zh" : "en"))}
              title={t.nav.languageSwitchTitle}
            >
              {locale === "en" ? "中文" : "EN"}
            </button>
          </div>

          <div className="woov-sec-pill">
            <ShieldCheck size={14} />
            <span>{t.auth.securityBadge}</span>
          </div>

          {!keystoreStatus ? (
            <div className="ok-empty-line">{t.home.loadingVaults}</div>
          ) : (
            <>
              <div className="segmented" style={{ alignSelf: "flex-start" }}>
                <button
                  type="button"
                  className={`seg-btn ${authTab === "main" ? "seg-active" : ""}`}
                  onClick={() => setAuthTab("main")}
                >
                  {initialized ? t.auth.tabUnlock : t.auth.tabCreate}
                </button>
                <button
                  type="button"
                  className={`seg-btn ${authTab === "import" ? "seg-active" : ""}`}
                  onClick={() => setAuthTab("import")}
                >
                  {t.auth.tabImport}
                </button>
              </div>

              {authTab === "main" && !initialized && (
                <form
                  style={{ display: "flex", flexDirection: "column", gap: 12 }}
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleCreateKeystore();
                  }}
                >
                  <div>
                    <h2 className="ok-sheet-title">{t.auth.createTitle}</h2>
                    <p className="woov-auth-sub">{t.auth.createSub}</p>
                  </div>
                  <div className="ok-field">
                    <div className="ok-label-row">
                      <span>{t.auth.passphraseLabel}</span>
                    </div>
                    <input
                      className="ok-input"
                      type="password"
                      placeholder={t.auth.passphrasePlaceholder}
                      value={authPassphrase}
                      onChange={(e) => setAuthPassphrase(e.target.value)}
                      autoFocus
                    />
                    {(() => {
                      const s = estimatePassphraseStrength(authPassphrase);
                      if (s.level === "empty") return null;
                      const label =
                        s.level === "pq"
                          ? t.auth.strengthPq
                          : s.level === "strong"
                            ? t.auth.strengthStrong
                            : s.level === "fair"
                              ? t.auth.strengthFair
                              : t.auth.strengthWeak;
                      return (
                        <div className="woov-strength-wrap" data-testid="create-pass-strength">
                          <div className="woov-strength-track">
                            <div
                              className={`woov-strength-fill woov-strength-${s.level}`}
                              style={{ width: `${s.score}%` }}
                            />
                          </div>
                          <div className="woov-strength-meta">
                            <span>
                              {t.auth.strengthLabel}: <strong>{label}</strong> (~{s.entropyBits} bits)
                            </span>
                            <span>{t.auth.passphraseLengthCount(s.length)}</span>
                          </div>
                          {s.error && <span className="woov-strength-err">{s.error}</span>}
                        </div>
                      );
                    })()}
                  </div>
                  <div className="ok-field">
                    <div className="ok-label-row">
                      <span>{t.auth.confirmLabel}</span>
                    </div>
                    <input
                      className="ok-input"
                      type="password"
                      placeholder={t.auth.confirmPlaceholder}
                      value={authConfirmPass}
                      onChange={(e) => setAuthConfirmPass(e.target.value)}
                    />
                  </div>
                  <button
                    type="submit"
                    className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                    disabled={!!busyAction || !authPassphrase || !authConfirmPass}
                  >
                    {t.auth.createBtn}
                  </button>
                </form>
              )}

              {authTab === "main" && initialized && (
                <form
                  style={{ display: "flex", flexDirection: "column", gap: 12 }}
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleUnlockKeystore();
                  }}
                >
                  <div>
                    <h2 className="ok-sheet-title">{t.auth.unlockTitle}</h2>
                    <p className="woov-auth-sub">{t.auth.unlockSub}</p>
                  </div>
                  <div className="ok-addr-box" style={{ textAlign: "left", fontSize: 11 }}>
                    {keystoreStatus.keystorePath}
                  </div>
                  <div className="ok-field">
                    <div className="ok-label-row">
                      <span>{t.auth.unlockPassphraseLabel}</span>
                    </div>
                    <input
                      className="ok-input"
                      type="password"
                      placeholder={t.auth.unlockPassphraseLabel}
                      value={authPassphrase}
                      onChange={(e) => setAuthPassphrase(e.target.value)}
                      autoFocus
                    />
                  </div>
                  <button
                    type="submit"
                    className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                    disabled={!!busyAction || !authPassphrase}
                  >
                    {t.auth.unlockBtn}
                  </button>
                </form>
              )}

              {authTab === "import" && (
                <form
                  style={{ display: "flex", flexDirection: "column", gap: 12 }}
                  onSubmit={(e) => {
                    e.preventDefault();
                    void handleImportBackup(authBackupJson, authPassphrase, false);
                  }}
                >
                  <div>
                    <h2 className="ok-sheet-title">{t.auth.importTitle}</h2>
                    <p className="woov-auth-sub">{t.auth.importSub}</p>
                  </div>
                  <div className="ok-field">
                    <div className="ok-label-row">
                      <span>{t.auth.backupFileLabel}</span>
                      <label className="ok-chip" style={{ cursor: "pointer" }}>
                        <Upload size={11} style={{ marginRight: 4 }} />
                        {t.auth.chooseFileBtn}
                        <input
                          type="file"
                          accept=".woov,.json,application/json"
                          style={{ display: "none" }}
                          onChange={(e) => handleBackupFileSelected(e, "auth")}
                        />
                      </label>
                    </div>
                    <textarea
                      className="ok-textarea"
                      placeholder={t.auth.backupPastePlaceholder}
                      value={authBackupJson}
                      onChange={(e) => setAuthBackupJson(e.target.value)}
                    />
                  </div>
                  {initialized && (
                    <div className="woov-auth-sub" style={{ fontSize: 12 }}>
                      {t.auth.importLocalMergeHint}
                    </div>
                  )}
                  {initialized && (
                    <div className="ok-field">
                      <div className="ok-label-row">
                        <span>{t.auth.localPassphraseLabel}</span>
                      </div>
                      <input
                        className="ok-input"
                        type="password"
                        placeholder={t.auth.localPassphraseLabel}
                        value={importLocalPass}
                        onChange={(e) => setImportLocalPass(e.target.value)}
                      />
                    </div>
                  )}
                  <div className="ok-field">
                    <div className="ok-label-row">
                      <span>{t.auth.backupPassphraseLabel}</span>
                    </div>
                    <input
                      className="ok-input"
                      type="password"
                      placeholder={t.auth.passphrasePlaceholder}
                      value={authPassphrase}
                      onChange={(e) => setAuthPassphrase(e.target.value)}
                    />
                  </div>
                  <button
                    type="submit"
                    className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                    disabled={!!busyAction || !authBackupJson.trim() || !authPassphrase || (initialized && !importLocalPass)}
                  >
                    {t.auth.importBtn}
                  </button>
                </form>
              )}
            </>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="ok-shell">
      {/* ---------------- Left Rail ---------------- */}
      <aside className="ok-rail">
        <div className="ok-brand">
          <div className="ok-brand-left">
            <div className="ok-logo" aria-hidden="true">
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none">
                <path
                  d="M12 2.5L20 7V17L12 21.5L4 17V7L12 2.5Z"
                  stroke="currentColor"
                  strokeWidth="2.1"
                />
                <circle cx="12" cy="12" r="2.8" fill="currentColor" />
              </svg>
            </div>
            <span className="ok-brand-name">WOOV</span>
          </div>

          <button
            type="button"
            className="ok-net-btn"
            onClick={handleToggleNetwork}
            title={t.nav.switchNetworkTitle}
          >
            <Globe size={11} />
            <span>
              {selectedNetwork === "testnet" ? t.common.testnetShort : t.common.devnetShort}
            </span>
          </button>
        </div>

        <nav className="ok-nav" aria-label={t.nav.mainNavAria}>
          <button
            type="button"
            className={`ok-nav-item ${navPage === "assets" ? "ok-nav-active" : ""}`}
            onClick={() => setNavPage("assets")}
          >
            <Wallet size={16} strokeWidth={1.9} />
            <span>{t.nav.assets}</span>
          </button>
          <button
            type="button"
            className={`ok-nav-item ${navPage === "inspector" ? "ok-nav-active" : ""}`}
            onClick={() =>
              openInspectorForVault(
                selectedVault?.index ?? 0,
                selectedVault?.burnRecord?.messageDigestHex ?? prepared?.messageDigestHex,
                selectedVault?.burnRecord?.sighashMode === "partial" || sighashMode === "partial",
              )
            }
          >
            <Cpu size={16} strokeWidth={1.9} />
            <span>{t.nav.principle}</span>
          </button>
          <button
            type="button"
            className={`ok-nav-item ${navPage === "settings" ? "ok-nav-active" : ""}`}
            onClick={() => setNavPage("settings")}
          >
            <Settings size={16} strokeWidth={1.9} />
            <span>{t.nav.settings}</span>
          </button>
        </nav>

        <div className="ok-rail-section">
          <div className="ok-rail-head">
            <span>{t.nav.vaultsTitle}</span>
            <button
              type="button"
              className="ok-icon-btn"
              onClick={handleCreateVault}
              disabled={!!busyAction || selectedVariant === "wots-plus"}
              title={
                selectedVariant === "wots-plus"
                  ? t.settings.v1CreateDisabledHint
                  : t.nav.createVaultAria
              }
              aria-label={t.nav.createVaultAria}
            >
              <Plus size={14} strokeWidth={2.2} />
            </button>
          </div>

          <div className="ok-vault-list">
            {vaultViews.map((v) => {
              const pSt = previewMode
                ? previewStore[selectedVariant]?.find((x) => x.info.index === v.index)?.txStatus
                : v.index === selectedVault?.index
                  ? burnedTxStatus
                  : undefined;
              const isPendingBackup = !isVaultAddressUnlocked(v) && !v.burnRecord;
              const isPending =
                isPendingBackup ||
                (v.burnRecord && !isBurnConfirmedOnChain(v.burnRecord)) ||
                (v.chainStatus.lifecycle === "BURNED" &&
                  (pSt === "pending" || pSt === "proposed"));
              const dotCls = isPending
                ? "ok-dot-pending"
                : v.chainStatus.lifecycle === "FUNDED"
                  ? "ok-dot-funded"
                  : v.chainStatus.lifecycle === "BURNED"
                    ? "ok-dot-burned"
                    : "ok-dot-unused";

              return (
                <button
                  key={`${v.variant}-${v.index}`}
                  type="button"
                  className={`ok-vault-row ${v.index === selectedVault?.index ? "ok-vault-row-active" : ""}`}
                  onClick={() => {
                    setSelectedIndex(v.index);
                    setNotice(null);
                  }}
                >
                  <span className="ok-vault-left">
                    <span className={`ok-dot ${dotCls}`} aria-hidden="true" />
                    <span>{t.hero.vaultName(v.index)}</span>
                  </span>
                  <span className="ok-vault-bal num-tabular">
                    {isPendingBackup
                      ? t.badge.backupRequired
                      : `${formatCkb(v.chainStatus.balanceShannons)} CKB`}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="ok-rail-footer">
          <div className="ok-node-pill num-tabular">
            <span className="ok-node-left">
              <span
                className={`ok-dot ${client || previewMode ? "ok-dot-funded" : "ok-dot-burned"}`}
              />
              <span>
                #{Number(tipBlock || 0).toLocaleString()}
                {previewMode ? ` · ${t.common.previewTag}` : ""}
              </span>
            </span>
            <button
              type="button"
              className="ok-icon-btn"
              onClick={handleRefresh}
              disabled={!!busyAction}
              title={t.nav.refreshStatusTitle}
              aria-label={t.nav.refreshStatusTitle}
            >
              <RefreshCw size={12} strokeWidth={2.1} />
            </button>
          </div>

          <div className="ok-footer-controls">
            <button
              type="button"
              className="ok-nav-item"
              onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
            >
              {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
              <span>{theme === "dark" ? t.nav.switchToLight : t.nav.switchToDark}</span>
            </button>
            {!previewMode && keystoreStatus?.unlocked && (
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => void handleLockKeystore()}
                title={t.nav.lockVaultTitle}
                aria-label={t.nav.lockVaultTitle}
              >
                <Lock size={14} strokeWidth={2} />
              </button>
            )}
            <button
              type="button"
              className="ok-lang-pill"
              onClick={() => setLocale((l) => (l === "en" ? "zh" : "en"))}
              title={t.nav.languageSwitchTitle}
              aria-label={t.nav.languageSwitchTitle}
            >
              {locale === "en" ? "中文" : "EN"}
            </button>
          </div>
        </div>
      </aside>

      {/* ---------------- Main Area ---------------- */}
      <div className="ok-main">
        {notice && (
          <div className={`ok-toast ${notice.kind === "err" ? "ok-toast-err" : "ok-toast-ok"}`}>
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

        {busyAction && <div className="ok-busy">{busyAction}</div>}

        {guardStatus?.needsHandover && (
          <div className="guard-banner guard-banner-warn">
            <div className="guard-banner-text">
              <ShieldAlert size={16} />
              <span>{t.guard.handoverBanner}</span>
            </div>
            <div className="ok-row-right">
              <button
                type="button"
                className="ok-btn ok-btn-sm ok-btn-amber"
                onClick={() => void handleStartHandover()}
              >
                {t.guard.handoverBtn}
              </button>
            </div>
          </div>
        )}

        {!guardStatus?.needsHandover && guardStatus?.needsResync && (
          <div className="guard-banner guard-banner-warn">
            <div className="guard-banner-text">
              <AlertTriangle size={16} />
              <span>{t.guard.resyncBanner}</span>
            </div>
            <div className="ok-row-right">
              <button
                type="button"
                className="ok-btn ok-btn-sm ok-btn-amber"
                onClick={() => void handleStartPairing()}
              >
                {t.guard.resyncBtn}
              </button>
            </div>
          </div>
        )}

        {!guardStatus?.needsHandover && !guardStatus?.needsResync && guardStatus?.recoveryPending && (
          <div className="guard-banner guard-banner-warn">
            <div className="guard-banner-text">
              <ShieldAlert size={16} />
              <span>{t.guard.recoveryBanner}</span>
            </div>
            <div className="ok-row-right">
              <button
                type="button"
                className="ok-btn ok-btn-sm ok-btn-amber"
                onClick={() => void handleStartPairing()}
              >
                {t.guard.resumeRecoveryBtn}
              </button>
            </div>
          </div>
        )}

        {/* ==================== PAGE 1: Assets ==================== */}
        {navPage === "assets" && (
          <main className="ok-container">
            {selectedVault ? (
              <>
                <section className="ok-hero">
                  <div className="ok-hero-meta">
                    <div className="ok-account-line">
                      <span className="ok-account-title">{t.hero.vaultName(selectedVault.index)}</span>
                      {!isVaultAddressUnlocked(selectedVault) && !selectedVault.burnRecord ? (
                        <button
                          type="button"
                          className="ok-addr-pill"
                          data-testid="hero-backup-gate-btn"
                          onClick={() =>
                            void handleOpenBackupQr(selectedVault.variant, selectedVault.index, selectedVault)
                          }
                          title={t.guard.receiveLockedHint}
                        >
                          <Lock size={12} />
                          <span>{t.badge.backupRequired}</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="ok-addr-pill"
                          onClick={copyHeroAddress}
                          title={selectedVault.address}
                        >
                          <span>{truncateMiddle(selectedVault.address, 10, 8)}</span>
                          {copiedHeroAddr ? (
                            <Check size={12} className="delta-good" />
                          ) : (
                            <Copy size={12} />
                          )}
                        </button>
                      )}
                      <span className={`ok-badge ${selectedBadge.cls}`}>
                        {selectedBadge.label}
                      </span>
                      <span className="ok-badge ok-badge-muted">
                        {selectedVault.variant === "wots-c" ? "v2 WOTS+C" : "v1 RFC 8391"}
                      </span>
                      {guardStatus?.paired && (
                        <span className="ok-badge ok-badge-funded">
                          <Smartphone size={11} />
                          {t.badge.guardPaired}
                        </span>
                      )}
                      {!selectedVault.burnRecord && (
                        selectedVault.guardBackupVerified ? (
                          <span className="ok-badge ok-badge-funded" data-testid="vault-backup-badge">
                            {t.badge.guardBackedUp}
                          </span>
                        ) : selectedVault.localBackupExportedAt ? (
                          <span className="ok-badge ok-badge-teal" data-testid="vault-backup-badge">
                            {t.badge.localBackupVerified}
                          </span>
                        ) : selectedVault.unbackedRiskAcknowledged ? (
                          <span className="ok-badge ok-badge-pending" data-testid="vault-backup-badge">
                            {t.badge.diskOnlyUnbacked}
                          </span>
                        ) : !isVaultAddressUnlocked(selectedVault) ? (
                          <span className="ok-badge ok-badge-pending" data-testid="vault-backup-badge">
                            {t.badge.backupRequired}
                          </span>
                        ) : null
                      )}
                      {!selectedVault.hasSecretKey && (
                        <span className="ok-badge ok-badge-burned">{t.badge.keyErased}</span>
                      )}
                    </div>
                  </div>

                  {(selectedVault.burnRecord !== null || !selectedVault.hasSecretKey) &&
                    selectedVault.chainStatus.balanceShannons > 0n && (
                      <div
                        className="ok-danger-strip"
                        role="alert"
                        data-testid="burned-late-deposit-alert"
                      >
                        <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 1 }} />
                        <span>
                          {t.send.lateDepositAlert(
                            formatCkb(selectedVault.chainStatus.balanceShannons),
                          )}
                        </span>
                      </div>
                    )}

                  {!isVaultAddressUnlocked(selectedVault) && !selectedVault.burnRecord && (
                    <div className="ok-inline-info">
                      <span>{t.guard.pendingBackupBanner(selectedVault.index)}</span>
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-amber"
                        onClick={() =>
                          void handleOpenBackupQr(selectedVault.variant, selectedVault.index, selectedVault)
                        }
                      >
                        <Smartphone size={13} />
                        <span>{t.guard.completeBackupBtn}</span>
                      </button>
                    </div>
                  )}

                  {selectedVault.burnRecord && canRetryFrozenBurn(selectedVault.burnRecord) && (
                    <div className="ok-inline-info">
                      <span>
                        {t.guard.retryBroadcastSub} [{selectedVault.burnRecord ? describeStatusLabel(selectedVault.burnRecord) : ""}]
                      </span>
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-amber"
                        disabled={!!busyAction}
                        onClick={() => void handleRetryFrozenBroadcast(selectedVault)}
                      >
                        <RefreshCw size={13} />
                        <span>{t.guard.retryBroadcastBtn}</span>
                      </button>
                      {selectedVault.burnRecord.sighashMode === "partial" &&
                        selectedVault.burnRecord.signedTxBytesHex && (
                          <button
                            type="button"
                            className="ok-btn ok-btn-sm ok-btn-secondary"
                            disabled={!!busyAction}
                            onClick={() => void handleRetryFrozenBroadcast(selectedVault, true)}
                          >
                            <span>{t.guard.retryWithNewSponsorBtn}</span>
                          </button>
                        )}
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-secondary"
                        onClick={() => handleExportFrozenTxHex(selectedVault)}
                      >
                        <Download size={13} />
                        <span>{t.guard.exportTxHexBtn}</span>
                      </button>
                    </div>
                  )}

                  {selectedVault.lockedIntent &&
                    !selectedVault.burnRecord &&
                    selectedVault.hasSecretKey && (
                      <div
                        className="ok-inline-info"
                        role="status"
                        data-testid="hero-locked-intent-banner"
                        style={{ borderColor: "rgba(245, 165, 36, 0.55)" }}
                      >
                        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                          <strong style={{ fontSize: 12.5 }}>{t.guard.heroLockedIntentTitle}</strong>
                          <span className="ok-row-sub">
                            {t.guard.heroLockedIntentSub(
                              truncateMiddle(selectedVault.lockedIntent.destination, 12, 8),
                              selectedVault.lockedIntent.sighashMode === "partial"
                                ? "Partial 0x01"
                                : "All 0x00",
                              truncateMiddle(selectedVault.lockedIntent.messageDigestHex, 10, 6),
                            )}
                          </span>
                        </div>
                      </div>
                    )}

                  <div className="ok-balance-block">
                    <div className="ok-balance-hero num-tabular">
                      {formatCkb(selectedVault.chainStatus.balanceShannons)}
                      <span>CKB</span>
                    </div>
                    <div className="ok-balance-sub num-tabular">
                      {selectedVault.chainStatus.lifecycle === "UNUSED" && t.hero.unusedSub}
                      {selectedVault.chainStatus.lifecycle === "FUNDED" &&
                        t.hero.fundedSub(selectedVault.chainStatus.liveCellCount)}
                      {selectedVault.chainStatus.lifecycle === "BURNED" &&
                        (selectedVault.burnRecord &&
                        isBurnConfirmedOnChain(selectedVault.burnRecord)
                          ? t.hero.burnedConfirmedSub
                          : t.hero.burnedPendingSub)}
                    </div>
                  </div>

                  <div className="ok-action-row">
                    <button
                      type="button"
                      className="ok-btn ok-btn-primary"
                      data-testid="hero-send-btn"
                      disabled={
                        (!selectedVault.lockedIntent &&
                          selectedVault.chainStatus.lifecycle !== "FUNDED") ||
                        !selectedVault.hasSecretKey ||
                        !!selectedVault.burnRecord ||
                        !isVaultAddressUnlocked(selectedVault) ||
                        guardStatus?.recoveryPending ||
                        guardStatus?.needsHandover ||
                        guardStatus?.needsResync ||
                        !!busyAction
                      }
                      onClick={() => {
                        if (selectedVault.lockedIntent) {
                          void openLockedIntentSendSheet(selectedVault);
                          return;
                        }
                        setPrepared(null);
                        setPreparedQuote(null);
                        setSendApproveSession(null);
                        setSendApproveCode("");
                        setSendError(null);
                        setSendStep("form");
                        setActiveSheet("send");
                      }}
                    >
                      <ArrowUpRight size={15} strokeWidth={2.2} />
                      <span>
                        {selectedVault.lockedIntent && !selectedVault.burnRecord
                          ? t.guard.resumeLockedSweepBtn
                          : t.hero.send}
                      </span>
                    </button>

                    <button
                      type="button"
                      className="ok-btn ok-btn-secondary"
                      disabled={selectedVault.chainStatus.lifecycle === "BURNED" || !!selectedVault.burnRecord || !!busyAction}
                      onClick={() => {
                        if (!isVaultAddressUnlocked(selectedVault) && !selectedVault.burnRecord) {
                          void handleOpenBackupQr(selectedVault.variant, selectedVault.index, selectedVault);
                        } else {
                          setActiveSheet("receive");
                        }
                      }}
                    >
                      {!isVaultAddressUnlocked(selectedVault) && !selectedVault.burnRecord ? (
                        <Lock size={14} strokeWidth={2.1} />
                      ) : (
                        <ArrowDownLeft size={15} strokeWidth={2.1} />
                      )}
                      <span>
                        {!isVaultAddressUnlocked(selectedVault) && !selectedVault.burnRecord
                          ? t.guard.completeBackupBtn
                          : t.hero.receive}
                      </span>
                    </button>

                    {canSpeedupSelected && selectedVault.burnRecord && (
                      <button
                        type="button"
                        className="ok-btn ok-btn-amber"
                        disabled={!!busyAction}
                        onClick={() => openSpeedupFor(selectedVault.burnRecord!)}
                      >
                        <Zap size={14} strokeWidth={2.2} />
                        <span>{t.hero.speedUp}</span>
                      </button>
                    )}

                    {guardStatus?.paired &&
                      selectedVault.burnRecord &&
                      canSyncBurnToGuard(selectedVault.burnRecord) && (
                        <button
                          type="button"
                          className="ok-btn ok-btn-secondary"
                          disabled={!!busyAction}
                          onClick={() =>
                            void handleOpenBurnSyncQr(selectedVault.variant, selectedVault.index)
                          }
                        >
                          <Smartphone size={14} />
                          <span>{t.guard.syncBurnBtn}</span>
                        </button>
                      )}

                    <button
                      type="button"
                      className="ok-btn ok-btn-ghost"
                      onClick={() =>
                        openInspectorForVault(
                          selectedVault.index,
                          selectedVault.burnRecord?.messageDigestHex,
                          selectedVault.burnRecord?.sighashMode === "partial" ||
                            sighashMode === "partial",
                        )
                      }
                    >
                      <Cpu size={14} strokeWidth={2} />
                      <span>{t.hero.howItWorks}</span>
                    </button>
                  </div>
                </section>

                <div className="ok-tabs" role="tablist">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={homeTab === "tokens"}
                    className={`ok-tab ${homeTab === "tokens" ? "ok-tab-active" : ""}`}
                    onClick={() => setHomeTab("tokens")}
                  >
                    {t.tabs.assets}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={homeTab === "vaults"}
                    className={`ok-tab ${homeTab === "vaults" ? "ok-tab-active" : ""}`}
                    onClick={() => setHomeTab("vaults")}
                  >
                    {t.tabs.allVaults(vaultViews.length)}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={homeTab === "activity"}
                    className={`ok-tab ${homeTab === "activity" ? "ok-tab-active" : ""}`}
                    onClick={() => setHomeTab("activity")}
                  >
                    {t.tabs.activity(activityItems.length)}
                  </button>
                </div>

                {homeTab === "tokens" && (
                  <div className="ok-list">
                    <div className="ok-list-row">
                      <div className="ok-row-left">
                        <div className="ok-token-badge">CKB</div>
                        <div>
                          <div className="ok-row-title">
                            <span>CKB</span>
                            <span className="ok-badge ok-badge-muted">Nervos Layer 1</span>
                          </div>
                          <div className="ok-row-sub">
                            <span>
                              {selectedVault.variant === "wots-c"
                                ? "One-Off WOTS+C (292 B)"
                                : "RFC 8391 WOTS+ (2,144 B)"}
                            </span>
                            <span>·</span>
                            <span className="num-tabular">
                              {t.home.liveCellsCount(selectedVault.chainStatus.liveCellCount)}
                            </span>
                          </div>
                        </div>
                      </div>
                      <div className="ok-row-right num-tabular">
                        <div>
                          <div className="ok-row-amount">
                            {formatCkb(selectedVault.chainStatus.balanceShannons)} CKB
                          </div>
                          <div className="ok-row-sub">
                            {selectedNetwork === "testnet"
                              ? t.common.testnetFull
                              : t.common.devnetFull}
                          </div>
                        </div>
                      </div>
                    </div>

                    {selectedVault.chainStatus.lifecycle === "UNUSED" && (
                      <div className="ok-list-row">
                        <div className="ok-row-left">
                          <div>
                            <div className="ok-row-title">{t.home.noAssetsTitle}</div>
                            <div className="ok-row-sub">
                              {!isVaultAddressUnlocked(selectedVault)
                                ? t.guard.receiveLockedHint
                                : t.home.noAssetsSub}
                            </div>
                          </div>
                        </div>
                        <button
                          type="button"
                          className="ok-btn ok-btn-sm ok-btn-secondary"
                          onClick={() => {
                            if (!isVaultAddressUnlocked(selectedVault)) {
                              void handleOpenBackupQr(selectedVault.variant, selectedVault.index, selectedVault);
                            } else {
                              setActiveSheet("receive");
                            }
                          }}
                        >
                          {!isVaultAddressUnlocked(selectedVault)
                            ? t.guard.completeBackupBtn
                            : t.home.getReceiveAddr}
                        </button>
                      </div>
                    )}

                    {selectedVault.burnRecord && (
                      <div className="ok-list-row">
                        <div className="ok-row-left">
                          <div
                            className={`ok-dir-badge ${
                              burnedTxStatus === "pending" || burnedTxStatus === "proposed"
                                ? "ok-dir-pending"
                                : ""
                            }`}
                          >
                            <ArrowUpRight size={16} />
                          </div>
                          <div>
                            <div className="ok-row-title">
                              <span>{t.home.oneOffSweep}</span>
                              <span
                                className={`ok-badge ${
                                  burnedTxStatus === "committed"
                                    ? "ok-badge-funded"
                                    : burnedTxStatus === "pending" || burnedTxStatus === "proposed"
                                      ? "ok-badge-pending"
                                      : "ok-badge-muted"
                                }`}
                              >
                                {burnedTxStatus === "committed" &&
                                selectedVault.burnRecord &&
                                isBurnConfirmedOnChain(selectedVault.burnRecord)
                                  ? t.common.confirmed
                                  : burnedTxStatus}
                              </span>
                            </div>
                            <div className="ok-row-sub num-tabular">
                              <span className="mono">
                                {truncateMiddle(selectedVault.burnRecord.txHash, 10, 8)}
                              </span>
                              <span>·</span>
                              <span>{selectedVault.burnRecord.witnessBytes} B Witness</span>
                              {selectedVault.burnRecord.cycles != null && (
                                <>
                                  <span>·</span>
                                  <span>{selectedVault.burnRecord.cycles.toLocaleString()} cycles</span>
                                </>
                              )}
                              {selectedVault.burnRecord.bumpCount > 0 && (
                                <>
                                  <span>·</span>
                                  <span>{t.home.bumpedCount(selectedVault.burnRecord.bumpCount)}</span>
                                </>
                              )}
                            </div>
                          </div>
                        </div>
                        <div className="ok-row-right">
                          {canSpeedupSelected && (
                            <button
                              type="button"
                              className="ok-btn ok-btn-sm ok-btn-amber"
                              onClick={() => openSpeedupFor(selectedVault.burnRecord!)}
                            >
                              {t.home.speedUpBtn}
                            </button>
                          )}
                          {explorerTxUrl(selectedVault.burnRecord.txHash) && (
                            <a
                              className="ok-link"
                              href={explorerTxUrl(selectedVault.burnRecord.txHash) ?? "#"}
                              target="_blank"
                              rel="noreferrer"
                              onClick={(e) => {
                                e.preventDefault();
                                openExternalUrl(explorerTxUrl(selectedVault.burnRecord!.txHash));
                              }}
                            >
                              <span>{t.home.explorerLink}</span>
                              <ExternalLink size={11} />
                            </a>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {homeTab === "vaults" && (
                  <div className="ok-list">
                    {vaultViews.map((v) => {
                      const isPendingBackup = !isVaultAddressUnlocked(v) && !v.burnRecord;
                      return (
                        <div
                          key={`${v.variant}-${v.index}`}
                          className="ok-list-row ok-list-row-click"
                          onClick={() => {
                            setSelectedIndex(v.index);
                            setHomeTab("tokens");
                          }}
                        >
                          <div className="ok-row-left">
                            <div className="ok-token-badge">#{v.index}</div>
                            <div>
                              <div className="ok-row-title">
                                <span>{t.hero.vaultName(v.index)}</span>
                                <span
                                  className={`ok-badge ${
                                    isPendingBackup
                                      ? "ok-badge-pending"
                                      : v.chainStatus.lifecycle === "FUNDED"
                                        ? "ok-badge-funded"
                                        : v.burnRecord && !isBurnConfirmedOnChain(v.burnRecord)
                                            ? "ok-badge-pending"
                                            : v.chainStatus.lifecycle === "BURNED"
                                              ? "ok-badge-burned"
                                              : "ok-badge-unused"
                                  }`}
                                >
                                  {isPendingBackup
                                    ? t.badge.backupRequired
                                    : v.chainStatus.lifecycle === "FUNDED"
                                      ? t.badge.funded
                                      : v.burnRecord && !isBurnConfirmedOnChain(v.burnRecord)
                                        ? t.badge.pending
                                        : v.chainStatus.lifecycle === "BURNED"
                                          ? t.badge.burned
                                          : t.badge.unused}
                                </span>
                                {!v.burnRecord && v.unbackedRiskAcknowledged && !v.guardBackupVerified && !v.localBackupExportedAt && (
                                  <span className="ok-badge ok-badge-pending">{t.badge.diskOnlyUnbacked}</span>
                                )}
                                {!v.burnRecord && !v.guardBackupVerified && v.localBackupExportedAt && (
                                  <span className="ok-badge ok-badge-teal">{t.badge.localBackupVerified}</span>
                                )}
                              </div>
                              <div className="ok-row-sub mono">
                                {isPendingBackup
                                  ? t.guard.receiveLockedHint
                                  : truncateMiddle(v.address, 14, 10)}
                              </div>
                            </div>
                          </div>

                          <div className="ok-row-right" onClick={(e) => e.stopPropagation()}>
                            {isPendingBackup ? (
                              <button
                                type="button"
                                className="ok-btn ok-btn-sm ok-btn-amber"
                                onClick={() => void handleOpenBackupQr(v.variant, v.index, v)}
                              >
                                {t.guard.completeBackupBtn}
                              </button>
                            ) : (
                              <CopyButton
                                value={v.address}
                                label={t.common.copy}
                                copiedLabel={t.common.copied}
                                compact
                              />
                            )}
                            <div className="ok-row-amount num-tabular">
                              {formatCkb(v.chainStatus.balanceShannons)} CKB
                            </div>
                          </div>
                        </div>
                      );
                    })}

                    <div className="ok-list-row">
                      <span className="ok-row-sub">{t.home.vaultIsolationNote}</span>
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-secondary"
                        onClick={handleCreateVault}
                        disabled={!!busyAction || selectedVariant === "wots-plus"}
                        title={
                          selectedVariant === "wots-plus"
                            ? t.settings.v1CreateDisabledHint
                            : t.home.createVaultBtn
                        }
                      >
                        <Plus size={13} />
                        <span>{t.home.createVaultBtn}</span>
                      </button>
                    </div>
                  </div>
                )}

                {homeTab === "activity" && (
                  <div className="ok-list">
                    {activityItems.length === 0 ? (
                      <div className="ok-empty-line">{t.home.noActivity}</div>
                    ) : (
                      activityItems.map(({ vault, record, status }) => (
                        <div key={`${record.variant}-${record.index}`} className="ok-list-row">
                          <div className="ok-row-left">
                            <div
                              className={`ok-dir-badge ${
                                status === "pending" || status === "proposed"
                                  ? "ok-dir-pending"
                                  : ""
                              }`}
                            >
                              <ArrowUpRight size={16} />
                            </div>
                            <div>
                              <div className="ok-row-title">
                                <span>
                                  {t.hero.vaultName(record.index)} →{" "}
                                  {truncateMiddle(record.destination, 8, 6)}
                                </span>
                                <span
                                  className={`ok-badge ${
                                    status === "committed"
                                      ? "ok-badge-funded"
                                      : status === "pending" || status === "proposed"
                                        ? "ok-badge-pending"
                                        : "ok-badge-muted"
                                  }`}
                                >
                                  {status === "committed" && isBurnConfirmedOnChain(record)
                                    ? t.common.confirmed
                                    : status}
                                </span>
                              </div>
                              <div className="ok-row-sub num-tabular">
                                <span className="mono">{truncateMiddle(record.txHash, 10, 8)}</span>
                                <span>·</span>
                                <span>
                                  {record.witnessBytes} B (
                                  {record.sighashMode === "partial" ? "Partial" : "All"})
                                </span>
                                {record.cycles != null && (
                                  <>
                                    <span>·</span>
                                    <span>{record.cycles.toLocaleString()} cycles</span>
                                  </>
                                )}
                                {record.lastFeeShannons != null && (
                                  <>
                                    <span>·</span>
                                    <span>{record.lastFeeShannons.toLocaleString()} shannons</span>
                                  </>
                                )}
                              </div>
                            </div>
                          </div>

                          <div className="ok-row-right">
                            {canRetryFrozenBurn(record) && (
                              <>
                                <button
                                  type="button"
                                  className="ok-btn ok-btn-sm ok-btn-amber"
                                  onClick={() => void handleRetryFrozenBroadcast(vault)}
                                >
                                  {t.guard.retryBroadcastBtn}
                                </button>
                                {record.sighashMode === "partial" && record.signedTxBytesHex && (
                                  <button
                                    type="button"
                                    className="ok-btn ok-btn-sm ok-btn-secondary"
                                    onClick={() => void handleRetryFrozenBroadcast(vault, true)}
                                  >
                                    {t.guard.retryWithNewSponsorBtn}
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="ok-btn ok-btn-sm ok-btn-secondary"
                                  onClick={() => handleExportFrozenTxHex(vault)}
                                >
                                  {t.guard.exportTxHexBtn}
                                </button>
                              </>
                            )}
                            {guardStatus?.paired &&
                              canSyncBurnToGuard(record) && (
                                <button
                                  type="button"
                                  className="ok-btn ok-btn-sm ok-btn-secondary"
                                  onClick={() =>
                                    void handleOpenBurnSyncQr(record.variant, record.index)
                                  }
                                >
                                  {t.guard.syncBurnBtn}
                                </button>
                              )}
                            {record.sighashMode === "partial" &&
                              record.witnessLockHex &&
                              record.partialInputs.length > 0 &&
                              status !== "committed" && (
                                <button
                                  type="button"
                                  className="ok-btn ok-btn-sm ok-btn-amber"
                                  onClick={() => openSpeedupFor(record)}
                                >
                                  {t.home.speedUpBtn}
                                </button>
                              )}
                            <button
                              type="button"
                              className="ok-link"
                              onClick={() =>
                                openInspectorForVault(
                                  vault.index,
                                  record.messageDigestHex,
                                  record.sighashMode === "partial",
                                )
                              }
                            >
                              {t.home.inspectChainsLink}
                            </button>
                            {explorerTxUrl(record.txHash) && (
                              <a
                                className="ok-link"
                                href={explorerTxUrl(record.txHash) ?? "#"}
                                target="_blank"
                                rel="noreferrer"
                                onClick={(e) => {
                                  e.preventDefault();
                                  openExternalUrl(explorerTxUrl(record.txHash));
                                }}
                              >
                                <ExternalLink size={12} />
                              </a>
                            )}
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                )}
              </>
            ) : (
              <div className="ok-empty-line">{t.home.loadingVaults}</div>
            )}
          </main>
        )}

        {/* ==================== PAGE 2: Principle ==================== */}
        {navPage === "inspector" && (
          <main className="ok-container">
            <div className="ok-page-head">
              <div>
                <h1 className="ok-page-title">{t.principle.title}</h1>
                <p className="muted">{t.principle.subtitle}</p>
              </div>
              <div className="ok-chip-row">
                {vaultViews.map((v) => (
                  <button
                    key={v.index}
                    type="button"
                    className={`ok-chip ${v.index === selectedVault?.index ? "ok-chip-active" : ""}`}
                    onClick={() =>
                      openInspectorForVault(
                        v.index,
                        v.burnRecord?.messageDigestHex,
                        v.burnRecord?.sighashMode === "partial" || sighashMode === "partial",
                      )
                    }
                  >
                    {t.hero.vaultName(v.index)}
                    {v.burnRecord ? t.principle.signedTag : ""}
                  </button>
                ))}
              </div>
            </div>

            {dualInspection ? (
              <ChainInspector
                dual={dualInspection}
                activeVariant={selectedVariant}
                locale={locale}
                sighashMode={
                  selectedVault?.burnRecord?.sighashMode ?? prepared?.sighashMode ?? sighashMode
                }
                actualCycles={selectedVault?.burnRecord?.cycles}
                lockArgsHex={selectedVault?.lockArgsHex}
              />
            ) : (
              <div className="ok-empty-line">{t.principle.computing}</div>
            )}
          </main>
        )}

        {/* ==================== PAGE 3: Settings ==================== */}
        {navPage === "settings" && (
          <main className="ok-container">
            <div className="ok-page-head">
              <h1 className="ok-page-title">{t.settings.title}</h1>
            </div>

            <section className="ok-settings-group">
              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>{t.settings.networkTitle}</strong>
                  <span>{t.settings.networkSub}</span>
                </div>
                <div className="segmented">
                  {availableNetworks.map((net) => (
                    <button
                      key={net}
                      type="button"
                      className={`seg-btn ${selectedNetwork === net ? "seg-active" : ""}`}
                      onClick={() => handleSelectNetwork(net)}
                    >
                      {net === "testnet" ? t.common.testnetFull : t.common.devnetFull}
                    </button>
                  ))}
                </div>
              </div>

              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>{t.settings.protocolTitle}</strong>
                  <span>
                    {selectedVariant === "wots-plus"
                      ? t.settings.v1LegacyNote
                      : t.settings.protocolSub}
                  </span>
                </div>
                <div className="segmented">
                  <button
                    type="button"
                    className={`seg-btn ${selectedVariant === "wots-c" ? "seg-active" : ""}`}
                    onClick={() => setSelectedVariant("wots-c")}
                    disabled={!availableVariantsForNetwork.has("wots-c")}
                  >
                    v2 WOTS+C (292 B)
                  </button>
                  {(hasLegacyV1Vaults || previewMode) && (
                    <button
                      type="button"
                      className={`seg-btn ${selectedVariant === "wots-plus" ? "seg-active" : ""}`}
                      onClick={() => setSelectedVariant("wots-plus")}
                      disabled={!availableVariantsForNetwork.has("wots-plus")}
                    >
                      v1 RFC 8391 (2,144 B)
                    </button>
                  )}
                </div>
              </div>

              {activeDeployment && (
                <div className="ok-setting-row">
                  <div className="ok-setting-label">
                    <strong>{t.settings.codeHashTitle}</strong>
                    <span className="mono">{activeDeployment.codeHash}</span>
                  </div>
                  <div className="ok-row-right">
                    <CopyButton
                      value={activeDeployment.codeHash}
                      label={t.common.copy}
                      copiedLabel={t.common.copied}
                      compact
                    />
                    {activeDeployment.explorerTxBaseUrl && (
                      <a
                        className="ok-link"
                        href={`${activeDeployment.explorerTxBaseUrl}${activeDeployment.depTxHash}`}
                        target="_blank"
                        rel="noreferrer"
                        onClick={(e) => {
                          e.preventDefault();
                          openExternalUrl(
                            `${activeDeployment.explorerTxBaseUrl}${activeDeployment.depTxHash}`,
                          );
                        }}
                      >
                        <span>{t.settings.deployTxLink}</span>
                        <ExternalLink size={11} />
                      </a>
                    )}
                  </div>
                </div>
              )}

              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>{t.settings.appearanceTitle}</strong>
                  <span>{t.settings.appearanceSub}</span>
                </div>
                <div className="segmented">
                  <button
                    type="button"
                    className={`seg-btn ${theme === "dark" ? "seg-active" : ""}`}
                    onClick={() => setTheme("dark")}
                  >
                    {t.settings.dark}
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${theme === "light" ? "seg-active" : ""}`}
                    onClick={() => setTheme("light")}
                  >
                    {t.settings.light}
                  </button>
                </div>
              </div>

              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>{t.settings.languageTitle}</strong>
                  <span>{t.settings.languageSub}</span>
                </div>
                <div className="segmented">
                  <button
                    type="button"
                    className={`seg-btn ${locale === "en" ? "seg-active" : ""}`}
                    onClick={() => setLocale("en")}
                  >
                    {t.settings.langEnglish}
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${locale === "zh" ? "seg-active" : ""}`}
                    onClick={() => setLocale("zh")}
                  >
                    {t.settings.langChinese}
                  </button>
                </div>
              </div>
            </section>

            {/* WOOV Mobile Guard Settings Card */}
            {guardStatus && (
              <section className="ok-settings-group">
                <div className="ok-setting-row">
                  <div className="ok-setting-label">
                    <div className="ok-account-line">
                      <strong>{t.guard.sectionTitle}</strong>
                      <span
                        className={`ok-badge ${
                          guardStatus.needsHandover || guardStatus.recoveryPending
                            ? "ok-badge-burned"
                            : guardStatus.needsResync
                              ? "ok-badge-pending"
                              : guardStatus.paired
                                ? "ok-badge-funded"
                                : "ok-badge-unused"
                        }`}
                      >
                        <Smartphone size={11} />
                        {guardStatus.needsHandover
                          ? t.badge.handoverRequired
                          : guardStatus.recoveryPending
                            ? t.badge.recoveryPending
                            : guardStatus.needsResync
                              ? t.badge.resyncRequired
                              : guardStatus.paired
                                ? t.badge.guardPaired
                                : t.badge.guardUnpaired}
                      </span>
                    </div>
                    <span>{t.guard.sectionSub}</span>
                  </div>
                  <div className="ok-row-right">
                    {guardStatus.needsHandover ? (
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-amber"
                        onClick={() => void handleStartHandover()}
                        disabled={!!busyAction}
                      >
                        <Smartphone size={13} />
                        <span>{t.guard.handoverBtn}</span>
                      </button>
                    ) : guardStatus.recoveryPending ? (
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-amber"
                        onClick={() => void handleStartPairing()}
                        disabled={!!busyAction}
                      >
                        <Smartphone size={13} />
                        <span>{t.guard.resumeRecoveryBtn}</span>
                      </button>
                    ) : guardStatus.needsResync ? (
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-amber"
                        onClick={() => void handleStartPairing()}
                        disabled={!!busyAction}
                      >
                        <Smartphone size={13} />
                        <span>{t.guard.resyncBtn}</span>
                      </button>
                    ) : !guardStatus.paired ? (
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-primary"
                        onClick={() => void handleStartPairing()}
                        disabled={!!busyAction}
                      >
                        <Smartphone size={13} />
                        <span>{t.guard.pairBtn}</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-secondary"
                        onClick={() => void handleStartPairing()}
                        disabled={!!busyAction}
                        title={t.guard.repairHint}
                        data-testid="guard-repair-btn"
                      >
                        <Smartphone size={13} />
                        <span>{t.guard.repairBtn}</span>
                      </button>
                    )}

                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-ghost"
                      onClick={() => {
                        if (previewMode) {
                          window.open(
                            `${window.location.origin}${window.location.pathname}?mode=guard`,
                            "_blank",
                            "noopener,noreferrer",
                          );
                        } else {
                          const u = window.location;
                          if (
                            !previewMode &&
                            !("__TAURI_INTERNALS__" in window) &&
                            (u.protocol === "http:" || u.protocol === "https:")
                          ) {
                            openExternalUrl(`${u.origin}${u.pathname}?mode=guard`);
                          }
                          document
                            .getElementById("woov-companion-guide")
                            ?.scrollIntoView({ behavior: "smooth", block: "nearest" });
                          setNotice({ kind: "ok", text: t.guard.companionUrlHint });
                        }
                      }}
                      title={t.guard.companionUrlHint}
                    >
                      <ExternalLink size={12} />
                      <span>{t.guard.openCompanionBtn}</span>
                    </button>
                  </div>
                </div>

                <div className="ok-setting-row">
                  <div className="ok-setting-label">
                    <strong>{t.guard.deviceNameLabel}</strong>
                    <span className="mono">
                      {t.guard.deviceIdLabel}: {truncateMiddle(guardStatus.deviceId, 12, 8)} · v{guardStatus.revision}
                    </span>
                    {(guardStatus.pendingBackupCount > 0 || guardStatus.unsyncedBurnCount > 0) && (
                      <div className="guard-pending-chips">
                        {guardStatus.pendingBackupCount > 0 && (
                          <span className="ok-badge ok-badge-pending">
                            {t.guard.pendingBackupsLabel}: {guardStatus.pendingBackupCount}
                          </span>
                        )}
                        {guardStatus.unsyncedBurnCount > 0 && (
                          <span className="ok-badge ok-badge-pending">
                            {t.guard.unsyncedBurnsLabel}: {guardStatus.unsyncedBurnCount}
                          </span>
                        )}
                      </div>
                    )}
                  </div>
                  <div className="ok-row-right">
                    <input
                      className="ok-input ok-input-sm"
                      style={{ width: 200 }}
                      type="text"
                      value={deviceNameInput}
                      onChange={(e) => setDeviceNameInput(e.target.value)}
                      maxLength={64}
                    />
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-secondary"
                      disabled={!deviceNameInput.trim() || deviceNameInput.trim() === guardStatus.deviceName}
                      onClick={() => void handleSaveDeviceName()}
                    >
                      {t.guard.saveNameBtn}
                    </button>
                  </div>
                </div>

                <div className="ok-route-a-note" style={{ margin: "0 18px 10px" }} data-testid="settings-route-a-note">
                  <ShieldAlert size={14} style={{ flexShrink: 0, marginTop: 1 }} />
                  <span>{t.guard.routeABoundaryNote}</span>
                </div>

                {guardStatus.paired &&
                  !guardStatus.needsHandover &&
                  !guardStatus.needsResync &&
                  !guardStatus.recoveryPending && (
                    <div className="ok-inline-info" style={{ marginBottom: 8 }}>
                      <span>{t.guard.repairHint}</span>
                    </div>
                  )}

                {/* Built-in LAN HTTPS server entry QR: phone scans once to open Guard page */}
                <div id="woov-companion-guide">
                  <GuardLanConnectBox locale={locale} />
                </div>

                {/* Optional external HTTPS hosting (cross-network / remote access) */}
                <details className="companion-guide-details">
                  <summary>{t.guard.externalHostingToggle}</summary>
                  <div className="companion-guide-box" style={{ marginTop: 10 }}>
                    <div className="ok-setting-label">
                      <span>{t.guard.companionUrlLabel}</span>
                      <div className="companion-url-row">
                        <input
                          className="ok-input ok-input-sm mono"
                          style={{ flex: 1, minWidth: 240 }}
                          type="text"
                          placeholder="https://your-host/?mode=guard"
                          value={companionUrlInput}
                          onChange={(e) => {
                            const v = e.target.value;
                            setCompanionUrlInput(v);
                            try {
                              localStorage.setItem("woov-guard-companion-url", v);
                            } catch {
                              // ignore storage failure for non-critical URL pref
                            }
                          }}
                          onFocus={(e) => e.currentTarget.select()}
                        />
                        {(/^https:\/\/.+/i.test(companionUrlInput.trim()) ||
                          /^http:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i.test(companionUrlInput.trim())) && (
                          <CopyButton
                            value={companionUrlInput.trim()}
                            label={t.guard.copyCompanionUrlBtn}
                            copiedLabel={t.common.copied}
                            compact
                          />
                        )}
                      </div>
                    </div>
                    <div className="ok-inline-info">
                      <span>{t.guard.companionWhyNotCamera}</span>
                    </div>
                    <ul className="companion-guide-steps">
                      <li>{t.guard.companionStep2}</li>
                      <li>{t.guard.companionStep3}</li>
                      <li>{t.guard.companionStep4}</li>
                    </ul>
                    <p className="muted" style={{ margin: 0, fontSize: 11.5, lineHeight: 1.5 }}>
                      {t.guard.companionHttpsNote}
                    </p>
                  </div>
                </details>

                <details className="guard-advanced-details">
                  <summary>{t.guard.advancedSettingsToggle}</summary>
                  <div className="guard-advanced-body">
                    {!guardStatus.paired && !guardStatus.needsHandover && (
                      <div className="ok-setting-row guard-inline-setting-row">
                        <div className="ok-setting-label">
                          <strong>{t.guard.handoverBtn}</strong>
                        </div>
                        <button
                          type="button"
                          className="ok-btn ok-btn-sm ok-btn-secondary"
                          onClick={() => void handleStartHandover()}
                          disabled={!!busyAction}
                        >
                          {t.guard.handoverBtn}
                        </button>
                      </div>
                    )}
                    {(guardStatus.paired ||
                      guardStatus.needsHandover ||
                      guardStatus.needsResync ||
                      guardStatus.recoveryPending) && (
                      <div className="ok-setting-row guard-inline-setting-row">
                        <div className="ok-setting-label">
                          <strong>{t.guard.lostPhoneBtn}</strong>
                          <span>{t.guard.lostPhoneWarn}</span>
                        </div>
                        <button
                          type="button"
                          className="ok-btn ok-btn-sm ok-btn-danger"
                          onClick={() => {
                            setLostPhonePass("");
                            setLostPhoneConfirmed(false);
                            setLostPhoneChainSynced(false);
                            setLostPhoneSyncedTip(null);
                            setLostPhoneError(null);
                            setLostPhoneModalOpen(true);
                          }}
                        >
                          <ShieldAlert size={13} />
                          <span>{t.guard.lostPhoneBtn}</span>
                        </button>
                      </div>
                    )}
                  </div>
                </details>
              </section>
            )}

            {/* Optional BYO External Fee Payer (strictly empty by default, never shared) */}
            <section className="ok-settings-group">
              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>{t.settings.feePayerTitle}</strong>
                  <span>{t.settings.feePayerSub}</span>
                </div>
                <div className="ok-row-right">
                  <input
                    className="ok-input ok-input-sm mono"
                    style={{ width: 250 }}
                    type="password"
                    placeholder={t.settings.feePayerPlaceholder}
                    value={feePayerPrivKey}
                    onChange={(e) => setFeePayerPrivKey(e.target.value)}
                    disabled={previewMode}
                  />
                  {feePayerPrivKey && (
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-ghost"
                      onClick={() => {
                        setFeePayerPrivKey("");
                        setFeePayerInfo(null);
                      }}
                      disabled={previewMode}
                    >
                      {t.common.clear}
                    </button>
                  )}
                </div>
              </div>

              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <span className={feePayerInfo ? "mono" : undefined}>
                    {feePayerInfo
                      ? t.settings.feePayerConfigured(feePayerInfo.address)
                      : t.settings.feePayerNotConfigured}
                  </span>
                </div>
                {feePayerInfo && (
                  <div className="ok-row-right num-tabular">
                    <span>{formatCkb(feePayerInfo.balanceShannons)} CKB</span>
                    <CopyButton
                      value={feePayerInfo.address}
                      label={t.common.copy}
                      copiedLabel={t.common.copied}
                      compact
                    />
                  </div>
                )}
              </div>
            </section>

            {wallet && (
              <section className="ok-settings-group">
                <div className="ok-setting-row">
                  <div className="ok-setting-label">
                    <strong>{t.settings.keystoreTitle}</strong>
                    <span>
                      {t.settings.keystoreSub(wallet.activeSecretCount, wallet.burnedKeyCount)}
                    </span>
                    <span className="mono">{keystoreStatus?.keystorePath ?? "~/.woov/keystore.enc"}</span>
                  </div>
                  <div className="ok-row-right">
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-secondary"
                      onClick={() => void handleExportBackup()}
                      disabled={!!busyAction}
                    >
                      <Download size={13} />
                      <span>{t.settings.exportBackupBtn}</span>
                    </button>
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-ghost"
                      onClick={() => setImportModalOpen(true)}
                      disabled={previewMode || !!busyAction}
                    >
                      <Upload size={13} />
                      <span>{t.settings.importBackupBtn}</span>
                    </button>
                    {!previewMode && (
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-danger"
                        onClick={() => void handleLockKeystore()}
                        disabled={!!busyAction}
                      >
                        <Lock size={13} />
                        <span>{t.settings.lockNowBtn}</span>
                      </button>
                    )}
                  </div>
                </div>

                <div className="ok-setting-row" style={{ flexDirection: "column", alignItems: "stretch", gap: 10 }}>
                  <div className="ok-setting-label">
                    <strong>{t.settings.changePassTitle}</strong>
                    <span>{t.settings.changePassSub}</span>
                  </div>
                  <div className="ok-pass-grid">
                    <input
                      className="ok-input ok-input-sm"
                      type="password"
                      placeholder={t.settings.currPassPlaceholder}
                      value={currPassInput}
                      onChange={(e) => setCurrPassInput(e.target.value)}
                      disabled={previewMode}
                    />
                    <input
                      className="ok-input ok-input-sm"
                      type="password"
                      placeholder={t.settings.newPassPlaceholder}
                      value={newPassInput}
                      onChange={(e) => setNewPassInput(e.target.value)}
                      disabled={previewMode}
                    />
                    <input
                      className="ok-input ok-input-sm"
                      type="password"
                      placeholder={t.settings.confirmPassPlaceholder}
                      value={confirmNewPassInput}
                      onChange={(e) => setConfirmNewPassInput(e.target.value)}
                      disabled={previewMode}
                    />
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-secondary"
                      onClick={() => void handleChangePassphrase()}
                      disabled={
                        previewMode ||
                        !!busyAction ||
                        !currPassInput ||
                        !newPassInput ||
                        !confirmNewPassInput
                      }
                    >
                      {t.settings.changePassBtn}
                    </button>
                  </div>
                  {(() => {
                    const s = estimatePassphraseStrength(newPassInput);
                    if (s.level === "empty") return null;
                    const label =
                      s.level === "pq"
                        ? t.auth.strengthPq
                        : s.level === "strong"
                          ? t.auth.strengthStrong
                          : s.level === "fair"
                            ? t.auth.strengthFair
                            : t.auth.strengthWeak;
                    return (
                      <div className="woov-strength-wrap" data-testid="change-pass-strength">
                        <div className="woov-strength-track">
                          <div
                            className={`woov-strength-fill woov-strength-${s.level}`}
                            style={{ width: `${s.score}%` }}
                          />
                        </div>
                        <div className="woov-strength-meta">
                          <span>
                            {t.auth.strengthLabel}: <strong>{label}</strong> (~{s.entropyBits} bits)
                          </span>
                          <span>{t.auth.passphraseLengthCount(s.length)}</span>
                        </div>
                        {s.error && <span className="woov-strength-err">{s.error}</span>}
                      </div>
                    );
                  })()}
                </div>
              </section>
            )}
          </main>
        )}
      </div>

      {/* ==================== Focused Sheet 1: Receive ==================== */}
      {activeSheet === "receive" && selectedVault && (
        <div
          className="ok-backdrop"
          onClick={() => setActiveSheet("none")}
          role="dialog"
          aria-modal="true"
          aria-label={t.receive.dialogAria}
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">{t.receive.title(selectedVault.index)}</h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => setActiveSheet("none")}
                aria-label={t.common.close}
              >
                <X size={16} />
              </button>
            </div>

            <div className="ok-qr-center">
              <QrCodeBox value={selectedVault.address} size={178} />
              <span className="ok-row-sub">
                {t.receive.networkHint(
                  selectedNetwork === "testnet" ? t.common.testnetFull : t.common.devnetShort,
                )}
              </span>
            </div>

            <div className="ok-addr-box">{selectedVault.address}</div>

            <div className="ok-row-right" style={{ justifyContent: "space-between" }}>
              <CopyButton
                value={selectedVault.address}
                label={t.receive.copyAddress}
                copiedLabel={t.common.copied}
              />
              {selectedNetwork === "testnet" && (
                <a
                  className="ok-link"
                  href="https://faucet.nervos.org/"
                  target="_blank"
                  rel="noreferrer"
                  onClick={(e) => {
                    e.preventDefault();
                    openExternalUrl("https://faucet.nervos.org/");
                  }}
                >
                  <span>{t.receive.faucetLink}</span>
                  <ExternalLink size={12} />
                </a>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 2: Send (2-Step) ==================== */}
      {activeSheet === "send" && selectedVault && (
        <div
          className="ok-backdrop"
          onClick={() => {
            setActiveSheet("none");
            setSendStep("form");
          }}
          role="dialog"
          aria-modal="true"
          aria-label={t.send.dialogAria}
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">
                {sendStep === "form"
                  ? t.send.titleForm(selectedVault.index)
                  : t.send.titleConfirm}
              </h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => {
                  setActiveSheet("none");
                  setSendStep("form");
                  setSendError(null);
                }}
                aria-label={t.common.close}
              >
                <X size={16} />
              </button>
            </div>

            {sendStep === "form" ? (
              <>
                <div className="ok-field">
                  <div className="ok-label-row">
                    <span>{t.send.amountLabel}</span>
                  </div>
                  <div className="ok-amount-box num-tabular">
                    <span className="ok-amount-val">
                      {formatCkb(selectedVault.chainStatus.balanceShannons)} CKB
                    </span>
                    <span className="ok-row-sub">{t.send.fullSweepBadge}</span>
                  </div>
                </div>

                <div className="ok-field">
                  <div className="ok-label-row">
                    <span>{t.send.destLabel}</span>
                    <div className="ok-chip-row">
                      <button
                        type="button"
                        className="ok-chip"
                        data-testid="vault-relay-btn"
                        disabled={!!busyAction}
                        onClick={() => void handleVaultRelay()}
                      >
                        {t.send.vaultRelayBtn}
                      </button>
                      {selectedNetwork === "devnet" && (
                        <button
                          type="button"
                          className="ok-chip"
                          onClick={() => setDestAddress(DEVNET_ACCOUNT_1_ADDRESS)}
                        >
                          Devnet #1
                        </button>
                      )}
                    </div>
                  </div>
                  <input
                    className="ok-input mono"
                    type="text"
                    placeholder="ckt1..."
                    value={destAddress}
                    onChange={(e) => setDestAddress(e.target.value)}
                  />
                </div>

                <div className="ok-field">
                  <div className="ok-label-row">
                    <span>{t.send.feeModeLabel}</span>
                  </div>
                  <div className="ok-fee-grid">
                    <button
                      type="button"
                      className={`ok-fee-card ${sighashMode === "partial" ? "ok-fee-card-active" : ""}`}
                      onClick={() => setSighashMode("partial")}
                    >
                      <strong style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span>{t.send.partialTitle}</span>
                        <span className="ok-badge ok-badge-funded" style={{ fontSize: 10, padding: "1px 6px" }}>
                          {t.send.partialRecommendedBadge}
                        </span>
                      </strong>
                      <span>{t.send.partialSub}</span>
                    </button>
                    <button
                      type="button"
                      className={`ok-fee-card ${sighashMode === "all" ? "ok-fee-card-active" : ""}`}
                      onClick={() => setSighashMode("all")}
                    >
                      <strong>{t.send.selfPaidTitle}</strong>
                      <span>{t.send.selfPaidSub}</span>
                    </button>
                  </div>
                </div>

                {missingFeePayerForSend && (
                  <div className="ok-inline-info">
                    <span>{t.send.partialFeeMissingNotice}</span>
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-secondary"
                      onClick={navigateToSettingsFromSheet}
                    >
                      {t.send.goToSettings}
                    </button>
                  </div>
                )}

                {sighashMode === "all" && (
                  <div className="ok-field" data-testid="all-fee-tier-selector">
                    <div className="ok-label-row">
                      <span>{t.send.allFeeTierLabel}</span>
                    </div>
                    <div className="ok-chip-row">
                      {(
                        [
                          {
                            id: "low",
                            label: `${t.send.allFeeLow} (${(feePolicyHint?.lowShPerKb ?? 1000).toLocaleString()} sh/KB)`,
                          },
                          {
                            id: "normal",
                            label: `${t.send.allFeeNormal} (${(feePolicyHint?.normalShPerKb ?? 2000).toLocaleString()} sh/KB)`,
                          },
                          {
                            id: "high",
                            label: `${t.send.allFeeHigh} (${(feePolicyHint?.highShPerKb ?? 5000).toLocaleString()} sh/KB)`,
                          },
                          { id: "custom", label: t.send.allFeeCustom },
                        ] as const
                      ).map((tier) => (
                        <button
                          key={tier.id}
                          type="button"
                          className={`ok-chip num-tabular ${allFeeTier === tier.id ? "ok-chip-active" : ""}`}
                          onClick={() => setAllFeeTier(tier.id)}
                        >
                          {tier.label}
                        </button>
                      ))}
                    </div>
                    {allFeeTier === "custom" && (
                      <input
                        className="ok-input num-tabular"
                        type="number"
                        min={1000}
                        step={100}
                        placeholder={t.send.allFeeCustomPlaceholder}
                        value={allCustomFeeRate}
                        onChange={(e) => setAllCustomFeeRate(e.target.value)}
                      />
                    )}
                  </div>
                )}

                {sighashMode === "partial" && !missingFeePayerForSend && (
                  <div className="ok-field">
                    <div className="ok-label-row">
                      <span>{t.send.initFeeLabel}</span>
                    </div>
                    <div className="ok-chip-row">
                      {[
                        { v: "1000", label: t.send.feeLowLabel },
                        { v: "2000", label: t.send.feeStdLabel },
                        { v: "5000", label: t.send.feeFastLabel },
                      ].map((p) => (
                        <button
                          key={p.v}
                          type="button"
                          className={`ok-chip num-tabular ${partialFeeRate === p.v ? "ok-chip-active" : ""}`}
                          onClick={() => setPartialFeeRate(p.v)}
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                    <input
                      className="ok-input num-tabular"
                      type="number"
                      min={1000}
                      step={100}
                      value={partialFeeRate}
                      onChange={(e) => setPartialFeeRate(e.target.value)}
                    />
                    <div className="muted" style={{ fontSize: 12 }}>
                      {t.send.feeRateHint}
                    </div>
                  </div>
                )}

                <button
                  type="button"
                  className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                  disabled={
                    !!busyAction ||
                    !destAddress.trim() ||
                    missingFeePayerForSend ||
                    (!client && !previewMode)
                  }
                  onClick={() => void handlePrepareSendStep()}
                >
                  {t.send.nextBtn}
                </button>
              </>
            ) : (
              prepared && (
                <>
                  <div className="ok-receipt">
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.send.receiptAmount}</span>
                      <span className="ok-receipt-v num-tabular">
                        <strong>{formatCkb(prepared.outputShannons)} CKB</strong>
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.send.receiptRecipient}</span>
                      <span className="ok-receipt-v mono" title={destAddress}>
                        {truncateMiddle(destAddress, 14, 10)}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.send.receiptFee}</span>
                      <span className="ok-receipt-v num-tabular">
                        {prepared.sighashMode === "partial"
                          ? t.send.receiptFeeSponsor(
                              (partialFeeQuote?.feeShannons ?? 0n).toLocaleString(),
                              (partialFeeQuote?.feeRateShannonsPerKb ?? parseWholeBigInt(partialFeeRate) ?? 1_000n).toLocaleString(),
                            )
                          : preparedQuote
                            ? t.send.allFeeQuoteSummary(
                                preparedQuote.feeRateShPerKb.toLocaleString(),
                                formatCkb(prepared.feeShannons),
                                prepared.feeShannons.toLocaleString(),
                                preparedQuote.sizeInBlockBytes,
                              )
                            : t.send.receiptFeeVault(formatCkb(prepared.feeShannons))}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.send.receiptScheme}</span>
                      <span className="ok-receipt-v num-tabular">
                        {selectedVariant === "wots-c" ? "v2 WOTS+C" : "v1 RFC 8391"} ·{" "}
                        {prepared.sighashMode === "partial" ? "Partial 0x01" : "All 0x00"}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.send.receiptDigest}</span>
                      <span className="ok-receipt-v mono" title={prepared.messageDigestHex}>
                        {truncateMiddle(prepared.messageDigestHex, 12, 10)}
                      </span>
                    </div>
                  </div>

                  {preparedQuote?.destinationIsPqVault === false && (
                    <div
                      className="ok-warn-strip"
                      role="alert"
                      data-testid="non-pq-dest-warning"
                    >
                      <AlertTriangle size={14} style={{ display: "inline", marginRight: 6, verticalAlign: "text-bottom" }} />
                      {t.send.nonPqDestWarning}
                    </div>
                  )}

                  <div className="ok-warn-strip">{t.send.burnWarning(selectedVault.index)}</div>

                  {selectedVault.restoredFromBackup &&
                    activeDeployment &&
                    !(selectedVault.chainVerifiedScriptIds ?? []).includes(scriptIdOfDeployment(activeDeployment)) && (
                    <div className="ok-inline-info" role="alert">
                      <span>{t.guard.chainUnverifiedWarn}</span>
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-secondary"
                        disabled={!!busyAction}
                        onClick={() => void handleRefresh()}
                      >
                        {t.guard.lostPhoneVerifyChainBtn}
                      </button>
                    </div>
                  )}

                  {selectedVault.restoredFromBackup &&
                    activeDeployment &&
                    (selectedVault.chainVerifiedScriptIds ?? []).includes(scriptIdOfDeployment(activeDeployment)) &&
                    !(selectedVault.chainConfirmedScriptIds ?? []).includes(scriptIdOfDeployment(activeDeployment)) && (
                    <div className="ok-inline-info" style={{ borderColor: "rgba(245, 165, 36, 0.6)" }}>
                      <span>{t.guard.restoredChainConfirmHint}</span>
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-amber"
                        disabled={!!busyAction}
                        onClick={() => void handleConfirmRestoredVaultChainStatus()}
                      >
                        {t.guard.restoredChainConfirmBtn}
                      </button>
                    </div>
                  )}

                  {guardStatus?.paired ? (
                    !selectedVault.lockedIntent ? (
                      <>
                        <div className="ok-inline-info" role="status" data-testid="prelock-hesitation-note">
                          <ShieldCheck size={14} style={{ flexShrink: 0 }} />
                          <span>{t.guard.lockIntentHint}</span>
                        </div>
                        {sendError && (
                          <div ref={sendErrorRef} className="ok-warn-strip" role="alert">
                            {sendError}
                          </div>
                        )}
                        {busyAction && (
                          <div className="ok-inline-info" role="status">
                            {busyAction}
                          </div>
                        )}
                        <HoldToSignButton
                          testId="lock-intent-hold-btn"
                          onConfirm={() => void handleLockSweepIntent()}
                          disabled={!!busyAction}
                          idleLabel={t.guard.lockIntentHoldIdle}
                          holdingLabel={t.guard.lockIntentHoldHolding}
                        />
                      </>
                    ) : (
                      <form
                        style={{ display: "flex", flexDirection: "column", gap: 16 }}
                        onSubmit={(e) => {
                          e.preventDefault();
                          const partialReady =
                            selectedVault.lockedIntent?.sighashMode !== "partial" ||
                            previewMode ||
                            hasValidFeePayer;
                          if (
                            sendApproveSession &&
                            partialReady &&
                            /^\d{6}$/.test(normalizeGuardCodeInput(sendApproveCode)) &&
                            !busyAction
                          ) {
                            void handleConfirmSignAndSend();
                          }
                        }}
                      >
                        <div
                          className="ok-inline-info"
                          role="status"
                          data-testid="intent-locked-strip"
                          style={{ borderColor: "rgba(245, 165, 36, 0.55)" }}
                        >
                          <Lock size={14} style={{ flexShrink: 0 }} />
                          <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                            <strong style={{ fontSize: 12.5 }}>
                              {t.guard.intentLockedStripTitle}
                            </strong>
                            <span className="ok-row-sub">{t.guard.intentLockedStripSub}</span>
                          </div>
                        </div>

                        {selectedVault.lockedIntent.sighashMode === "partial" &&
                          (!previewMode && !hasValidFeePayer ? (
                            <div className="ok-inline-info">
                              <span>{t.send.partialFeeMissingNotice}</span>
                              <button
                                type="button"
                                className="ok-btn ok-btn-sm ok-btn-secondary"
                                onClick={navigateToSettingsFromSheet}
                              >
                                {t.send.goToSettings}
                              </button>
                            </div>
                          ) : (
                            <div className="ok-field" data-testid="locked-partial-fee-adjust">
                              <div className="ok-label-row">
                                <span>{t.send.initFeeLabel}</span>
                              </div>
                              <div className="ok-chip-row">
                                {[
                                  { v: "1000", label: t.send.feeLowLabel },
                                  { v: "2000", label: t.send.feeStdLabel },
                                  { v: "5000", label: t.send.feeFastLabel },
                                ].map((p) => (
                                  <button
                                    key={p.v}
                                    type="button"
                                    className={`ok-chip num-tabular ${partialFeeRate === p.v ? "ok-chip-active" : ""}`}
                                    disabled={!!busyAction}
                                    onClick={() => void handleRequoteLockedPartialFee(p.v)}
                                  >
                                    {p.label}
                                  </button>
                                ))}
                              </div>
                              <input
                                className="ok-input num-tabular"
                                type="number"
                                min={1000}
                                step={100}
                                disabled={!!busyAction}
                                value={partialFeeRate}
                                onChange={(e) => void handleRequoteLockedPartialFee(e.target.value)}
                              />
                            </div>
                          ))}

                        {sendApproveSession ? (
                          <ErrorBoundary
                            title={t.guard.qrPanelErrorTitle}
                            dismissLabel={t.common.close}
                            onDismiss={() => setSendApproveSession(null)}
                          >
                            <div className="guard-send-box" data-approve-uri={sendApproveSession.uri}>
                              <div className="guard-send-head">
                                <span className="ok-badge ok-badge-funded">
                                  <Smartphone size={11} />
                                  {t.guard.sendApproveTitle}
                                </span>
                                <CopyButton
                                  value={sendApproveSession.uri}
                                  label={t.guard.copyUriBtn}
                                  copiedLabel={t.common.copied}
                                  compact
                                />
                              </div>
                              <span className="ok-row-sub">{t.guard.sendApproveSub}</span>
                              <div className="ok-route-a-note" data-testid="send-route-a-note">
                                <ShieldAlert size={13} style={{ flexShrink: 0, marginTop: 1 }} />
                                <span>{t.guard.routeABoundaryNote}</span>
                              </div>
                              <div className="guard-send-body">
                                <QrCodeBox
                                  value={sendApproveSession.uri}
                                  size={336}
                                  label="Mobile Guard Approve QR"
                                  copyLabel={t.guard.copyUriBtn}
                                  copiedLabel={t.common.copied}
                                  errorTitle={t.guard.qrTooBigTitle}
                                  errorHint={t.guard.qrTooBigHint}
                                />
                                <div className="guard-send-input-col">
                                  <label className="ok-label-row" htmlFor="send-approve-code-input">
                                    <span>{t.guard.codeInputLabel}</span>
                                  </label>
                                  <input
                                    id="send-approve-code-input"
                                    className="ok-input mono guard-code-input"
                                    type="text"
                                    inputMode="numeric"
                                    maxLength={9}
                                    autoComplete="one-time-code"
                                    autoFocus
                                    disabled={!!busyAction}
                                    placeholder={t.guard.sendApproveInputPlaceholder}
                                    value={sendApproveCode}
                                    onChange={(e) => {
                                      setSendApproveCode(e.target.value.replace(/[^\d\s-]/g, ""));
                                      setSendError(null);
                                    }}
                                  />
                                  {/^\d{6}$/.test(normalizeGuardCodeInput(sendApproveCode)) ? (
                                    <span className="ok-row-sub" style={{ color: "var(--brand)" }}>
                                      {t.guard.sendApproveReadyHint}
                                    </span>
                                  ) : (
                                    <span className="ok-row-sub">{t.guard.sendApproveRequiredHint}</span>
                                  )}
                                </div>
                              </div>
                            </div>
                          </ErrorBoundary>
                        ) : (
                          <div className="ok-inline-info" role="status">
                            <span>{t.guard.sendApproveTitle}</span>
                            <button
                              type="button"
                              className="ok-btn ok-btn-sm ok-btn-secondary"
                              disabled={!!busyAction}
                              onClick={() => void openLockedIntentSendSheet(selectedVault)}
                            >
                              {t.guard.sendApproveRetryQrBtn}
                            </button>
                          </div>
                        )}

                        {sendError && (
                          <div ref={sendErrorRef} className="ok-warn-strip" role="alert">
                            {sendError}
                          </div>
                        )}
                        {busyAction && (
                          <div className="ok-inline-info" role="status">
                            {busyAction}
                          </div>
                        )}

                        <button
                          type="submit"
                          className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full send-approve-submit-btn"
                          disabled={
                            !sendApproveSession ||
                            (selectedVault.lockedIntent.sighashMode === "partial" &&
                              !previewMode &&
                              !hasValidFeePayer) ||
                            !/^\d{6}$/.test(normalizeGuardCodeInput(sendApproveCode)) ||
                            !!busyAction
                          }
                        >
                          <ShieldCheck size={15} />
                          <span>
                            {busyAction ? busyAction : t.guard.sendApproveConfirmBtn}
                          </span>
                        </button>
                      </form>
                    )
                  ) : (
                    <>
                      {sendError && (
                        <div className="ok-warn-strip" role="alert">
                          {sendError}
                        </div>
                      )}
                      {busyAction && (
                        <div className="ok-inline-info" role="status">
                          {busyAction}
                        </div>
                      )}
                      <HoldToSignButton
                        onConfirm={() => void handleConfirmSignAndSend()}
                        disabled={!!busyAction}
                        idleLabel={t.send.sweepAllBurnCta}
                        holdingLabel={t.send.holdToSignHolding}
                      />
                    </>
                  )}

                  {selectedVault.lockedIntent ? (
                    <button
                      type="button"
                      className="ok-btn ok-btn-rect ok-btn-ghost ok-btn-full"
                      data-testid="close-locked-intent-btn"
                      disabled={!!busyAction}
                      onClick={() => {
                        setActiveSheet("none");
                        setSendError(null);
                      }}
                    >
                      {t.guard.closeAndResumeLaterBtn}
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="ok-btn ok-btn-rect ok-btn-ghost ok-btn-full"
                      disabled={!!busyAction}
                      onClick={() => {
                        setSendError(null);
                        setSendStep("form");
                      }}
                    >
                      {t.send.backBtn}
                    </button>
                  )}
                </>
              )
            )}
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 3: Speed Up (RBF) ==================== */}
      {activeSheet === "speedup" && speedupTarget && (
        <div
          className="ok-backdrop"
          onClick={() => setActiveSheet("none")}
          role="dialog"
          aria-modal="true"
          aria-label={t.speedup.dialogAria}
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">{t.speedup.title}</h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => setActiveSheet("none")}
                aria-label={t.common.close}
              >
                <X size={16} />
              </button>
            </div>

            <p className="muted" style={{ margin: 0 }}>
              {t.speedup.desc(speedupTarget.witnessBytes)}
            </p>

            <div className="ok-receipt">
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">{t.speedup.currentTx}</span>
                <span className="ok-receipt-v mono" title={speedupTarget.txHash}>
                  {truncateMiddle(speedupTarget.txHash, 12, 10)}
                </span>
              </div>
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">{t.speedup.currentFee}</span>
                <span className="ok-receipt-v num-tabular">
                  {(speedupTarget.lastFeeShannons ?? 0).toLocaleString()} shannons (
                  {formatCkb(BigInt(speedupTarget.lastFeeShannons ?? 0))} CKB)
                </span>
              </div>
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">{t.speedup.frozenSig}</span>
                <span className="ok-receipt-v num-tabular">
                  {t.speedup.frozenSigVal(speedupTarget.witnessBytes, speedupTarget.bumpCount)}
                </span>
              </div>
            </div>

            {missingFeePayerForSpeedup && (
              <div className="ok-inline-info">
                <span>{t.speedup.feeMissingNotice}</span>
                <button
                  type="button"
                  className="ok-btn ok-btn-sm ok-btn-secondary"
                  onClick={navigateToSettingsFromSheet}
                >
                  {t.send.goToSettings}
                </button>
              </div>
            )}

            <div className="ok-field">
              <div className="ok-label-row">
                <span>{t.speedup.newFeeLabel}</span>
              </div>
              <div className="ok-chip-row">
                {[
                  {
                    val: String(Math.max((speedupTarget.lastFeeShannons ?? 2000) * 2, 10_000)),
                    label: "2×",
                  },
                  {
                    val: String(Math.max((speedupTarget.lastFeeShannons ?? 2000) * 10, 50_000)),
                    label: "10×",
                  },
                  { val: "500000", label: t.speedup.fastPreset },
                ].map((opt) => (
                  <button
                    key={opt.label}
                    type="button"
                    className={`ok-chip num-tabular ${bumpFeeInput === opt.val ? "ok-chip-active" : ""}`}
                    onClick={() => setBumpFeeInput(opt.val)}
                  >
                    {opt.label} ({Number(opt.val).toLocaleString()})
                  </button>
                ))}
              </div>
              <input
                className="ok-input num-tabular"
                type="number"
                min={1000}
                step={10000}
                value={bumpFeeInput}
                onChange={(e) => setBumpFeeInput(e.target.value)}
              />
              {(() => {
                const parsed = parseWholeBigInt(bumpFeeInput);
                if (!parsed || parsed <= 0n) return null;
                const estSize = estimatePartialSponsoredTxSizeBytes({
                  partialInputCount: Math.max(1, speedupTarget.partialInputs.length),
                  variant: speedupTarget.variant,
                });
                const estRate = (parsed * 1_000n) / BigInt(estSize);
                return (
                  <div className="muted" style={{ fontSize: 12 }}>
                    {t.speedup.targetRateEstimate(estRate.toLocaleString(), estSize)}
                  </div>
                );
              })()}
              <div className="muted" style={{ fontSize: 12 }}>
                {t.speedup.policyHint}
              </div>
            </div>

            <button
              type="button"
              className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
              disabled={!!busyAction || missingFeePayerForSpeedup || (!client && !previewMode)}
              onClick={() => void handleConfirmBumpFee()}
            >
              <Zap size={15} strokeWidth={2.1} />
              <span>{t.speedup.confirmBtn}</span>
            </button>
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 4: Import Encrypted Backup ==================== */}
      {importModalOpen && (
        <div
          className="ok-backdrop"
          onClick={() => setImportModalOpen(false)}
          role="dialog"
          aria-modal="true"
          aria-label={t.settings.importModalTitle}
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">{t.settings.importModalTitle}</h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => setImportModalOpen(false)}
                aria-label={t.common.close}
              >
                <X size={16} />
              </button>
            </div>

            <p className="muted" style={{ margin: 0 }}>
              {t.settings.importModalSub}
            </p>

            <div className="ok-field">
              <div className="ok-label-row">
                <span>{t.auth.backupFileLabel}</span>
                <label className="ok-chip" style={{ cursor: "pointer" }}>
                  <Upload size={11} style={{ marginRight: 4 }} />
                  {t.auth.chooseFileBtn}
                  <input
                    type="file"
                    accept=".woov,.json,application/json"
                    style={{ display: "none" }}
                    onChange={(e) => handleBackupFileSelected(e, "modal")}
                  />
                </label>
              </div>
              <textarea
                className="ok-textarea"
                placeholder={t.auth.backupPastePlaceholder}
                value={importBackupJson}
                onChange={(e) => setImportBackupJson(e.target.value)}
              />
            </div>

            <div className="ok-field">
              <div className="ok-label-row">
                <span>{t.auth.backupPassphraseLabel}</span>
              </div>
              <input
                className="ok-input"
                type="password"
                placeholder={t.auth.passphrasePlaceholder}
                value={importBackupPass}
                onChange={(e) => setImportBackupPass(e.target.value)}
              />
            </div>

            <button
              type="button"
              className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
              disabled={!!busyAction || !importBackupJson.trim() || !importBackupPass}
              onClick={() => void handleImportBackup(importBackupJson, importBackupPass, true)}
            >
              {t.auth.importBtn}
            </button>
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 5: Mobile Guard QR Modal ==================== */}
      {guardModal && (
        <div
          className="ok-backdrop"
          onClick={closeGuardModal}
          role="dialog"
          aria-modal="true"
          aria-label="Mobile Guard QR"
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <ErrorBoundary
              resetKey={guardModal.session.uri}
              title={t.guard.qrPanelErrorTitle}
              dismissLabel={t.common.close}
              onDismiss={closeGuardModal}
            >
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">
                {guardModal.kind === "pair" && t.guard.modalPairTitle}
                {guardModal.kind === "backup" &&
                  t.guard.modalBackupTitle(guardModal.index ?? 0)}
                {guardModal.kind === "burn" && t.guard.modalBurnTitle(guardModal.index ?? 0)}
                {guardModal.kind === "handover" && t.guard.modalHandoverTitle}
              </h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={closeGuardModal}
                aria-label={t.common.close}
              >
                <X size={16} />
              </button>
            </div>

            <div className="guard-stepper">
              <div className="guard-step-item">
                <span className="guard-step-num">1</span>
                <span>{t.guard.step1Scan}</span>
              </div>
              <span className="guard-step-arrow">→</span>
              <div className="guard-step-item">
                <span className="guard-step-num">2</span>
                <span>{t.guard.step2Confirm}</span>
              </div>
              <span className="guard-step-arrow">→</span>
              <div className="guard-step-item guard-step-item-primary">
                <span className="guard-step-num">3</span>
                <span>{t.guard.step3Code}</span>
              </div>
            </div>

            <p className="muted guard-modal-sub">
              {guardModal.kind === "pair" &&
                (guardModal.session.inlineEnvelopeIncluded
                  ? t.guard.modalPairSubInline
                  : t.guard.modalPairSubExternal)}
              {guardModal.kind === "backup" && t.guard.modalBackupSub}
              {guardModal.kind === "burn" && t.guard.modalBurnSub}
              {guardModal.kind === "handover" && t.guard.modalHandoverSub}
            </p>
            {guardModal.kind === "pair" && (
              <p className="muted guard-modal-sub" style={{ fontSize: 12 }}>{t.guard.modalPairLanHint}</p>
            )}

            <div className="ok-qr-center">
              <QrCodeBox
                value={guardModal.session.uri}
                size={324}
                label={`Mobile Guard ${guardModal.kind.toUpperCase()} QR`}
                copyLabel={t.guard.copyUriBtn}
                copiedLabel={t.common.copied}
                errorTitle={t.guard.qrTooBigTitle}
                errorHint={t.guard.qrTooBigHint}
              />
              <div className="ok-row-right guard-qr-meta-row">
                <span className="guard-rev-hint mono num-tabular">
                  Rev v{guardModal.session.revision}
                </span>
                <CopyButton
                  value={guardModal.session.uri}
                  label={t.guard.copyUriBtn}
                  copiedLabel={t.common.copied}
                  compact
                />
                {guardModal.kind === "pair" && !guardModal.session.inlineEnvelopeIncluded && (
                  <button
                    type="button"
                    className="ok-btn ok-btn-sm ok-btn-secondary"
                    onClick={() => void handleExportBackup()}
                  >
                    <Download size={13} />
                    <span>{t.guard.exportBaseFirstBtn}</span>
                  </button>
                )}
              </div>
            </div>

            <details className="lan-modal-details">
              <summary>{t.guard.lanModalToggle}</summary>
              <GuardLanConnectBox locale={locale} compact />
            </details>

            <form
              style={{ display: "flex", flexDirection: "column", gap: 10 }}
              onSubmit={(e) => {
                e.preventDefault();
                void handleConfirmGuardModal();
              }}
            >
              <div className="ok-field">
                <div className="ok-label-row">
                  <span>{t.guard.codeInputLabel}</span>
                </div>
                <input
                  className="ok-input mono guard-code-input"
                  type="text"
                  inputMode="numeric"
                  maxLength={9}
                  placeholder={t.guard.codeInputPlaceholder}
                  autoComplete="one-time-code"
                  value={guardCodeInput}
                  onChange={(e) => {
                    setGuardCodeInput(e.target.value.replace(/[^\d\s-]/g, ""));
                    if (guardModalError) setGuardModalError(null);
                  }}
                  autoFocus
                />
              </div>

              {guardModalError && (
                <div className="ok-warn-strip" role="alert" data-testid="guard-modal-error">
                  {guardModalError}
                </div>
              )}

              <button
                type="submit"
                className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                disabled={normalizeGuardCodeInput(guardCodeInput).length !== 6 || !!busyAction}
              >
                <ShieldCheck size={15} />
                <span>{busyAction ? busyAction : t.guard.confirmCodeBtn}</span>
              </button>

              {guardModal.kind === "burn" && (
                <button
                  type="button"
                  className="ok-btn ok-btn-rect ok-btn-ghost ok-btn-full"
                  onClick={closeGuardModal}
                >
                  {t.guard.skipForNowBtn}
                </button>
              )}
            </form>
            </ErrorBoundary>
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 6: Lost Phone Disaster Recovery ==================== */}
      {lostPhoneModalOpen && guardStatus && (
        <div
          className="ok-backdrop"
          onClick={() => {
            setLostPhoneModalOpen(false);
            setLostPhoneError(null);
          }}
          role="dialog"
          aria-modal="true"
          aria-label={t.guard.lostPhoneTitle}
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">{t.guard.lostPhoneTitle}</h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => {
                  setLostPhoneModalOpen(false);
                  setLostPhoneError(null);
                }}
                aria-label={t.common.close}
              >
                <X size={16} />
              </button>
            </div>

            <div className="ok-warn-strip">{t.guard.lostPhoneWarn}</div>

            <div className="ok-receipt">
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">{t.guard.lostPhoneMetaDevice}</span>
                <span className="ok-receipt-v">
                  <strong>{guardStatus.deviceName}</strong> ({truncateMiddle(guardStatus.deviceId, 8, 6)})
                </span>
              </div>
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">{t.guard.lostPhoneMetaRev}</span>
                <span className="ok-receipt-v num-tabular">v{guardStatus.revision}</span>
              </div>
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">{t.guard.lostPhoneMetaVaults}</span>
                <span className="ok-receipt-v num-tabular">{guardStatus.totalVaultCount}</span>
              </div>
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">{t.guard.lostPhoneMetaLatest}</span>
                <span className="ok-receipt-v num-tabular">
                  {guardStatus.latestVaultCreatedAtUnix > 0
                    ? new Date(guardStatus.latestVaultCreatedAtUnix * 1000).toLocaleString()
                    : "-"}
                </span>
              </div>
            </div>

            <button
              type="button"
              className="ok-btn ok-btn-rect ok-btn-secondary ok-btn-full"
              disabled={!!busyAction}
              onClick={() => void verifyChainSyncForRecovery()}
            >
              <RefreshCw size={14} />
              <span>
                {lostPhoneChainSynced && lostPhoneSyncedTip
                  ? t.guard.lostPhoneChainVerified(String(lostPhoneSyncedTip))
                  : t.guard.lostPhoneVerifyChainBtn}
              </span>
            </button>

            <label className="guard-checkbox-row">
              <input
                type="checkbox"
                checked={lostPhoneConfirmed}
                onChange={(e) => {
                  setLostPhoneConfirmed(e.target.checked);
                  if (lostPhoneError) setLostPhoneError(null);
                }}
              />
              <span>{t.guard.lostPhoneCheckbox}</span>
            </label>

            {!previewMode && (
              <div className="ok-field">
                <div className="ok-label-row">
                  <span>{t.guard.lostPhonePassLabel}</span>
                </div>
                <input
                  className="ok-input"
                  type="password"
                  placeholder={t.auth.passphrasePlaceholder}
                  value={lostPhonePass}
                  onChange={(e) => {
                    setLostPhonePass(e.target.value);
                    if (lostPhoneError) setLostPhoneError(null);
                  }}
                />
              </div>
            )}

            {lostPhoneError && (
              <div className="ok-warn-strip" role="alert" data-testid="lost-phone-error">
                {lostPhoneError}
              </div>
            )}

            <button
              type="button"
              className="ok-btn ok-btn-rect ok-btn-danger ok-btn-full"
              disabled={
                !!busyAction ||
                !lostPhoneChainSynced ||
                !lostPhoneSyncedTip ||
                !lostPhoneConfirmed ||
                (!previewMode && !lostPhonePass)
              }
              onClick={() => void handleResetLostPhone()}
            >
              <ShieldAlert size={15} />
              <span>{t.guard.lostPhoneConfirmBtn}</span>
            </button>
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 7: Re-Pair Passphrase Gate (Route A) ==================== */}
      {repairPassModalOpen && (
        <div
          className="ok-backdrop"
          onClick={() => {
            setRepairPassModalOpen(false);
            setRepairPassError(null);
          }}
          role="dialog"
          aria-modal="true"
          aria-label={t.guard.repairPassTitle}
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">{t.guard.repairPassTitle}</h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => {
                  setRepairPassModalOpen(false);
                  setRepairPassError(null);
                }}
                aria-label={t.common.close}
              >
                <X size={16} />
              </button>
            </div>
            <p className="muted" style={{ margin: 0 }}>{t.guard.repairPassSub}</p>
            <form
              style={{ display: "flex", flexDirection: "column", gap: 12 }}
              onSubmit={(e) => {
                e.preventDefault();
                void handleConfirmRepairPassphrase();
              }}
            >
              <div className="ok-field">
                <div className="ok-label-row">
                  <span>{t.guard.repairPassLabel}</span>
                </div>
                <input
                  className="ok-input"
                  type="password"
                  placeholder={t.auth.unlockPassphraseLabel}
                  value={repairPassInput}
                  onChange={(e) => {
                    setRepairPassInput(e.target.value);
                    if (repairPassError) setRepairPassError(null);
                  }}
                  autoFocus
                />
              </div>
              {repairPassError && (
                <div className="ok-warn-strip" role="alert" data-testid="repair-pass-error">
                  {repairPassError}
                </div>
              )}
              <button
                type="submit"
                className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                disabled={!!busyAction || !repairPassInput}
              >
                <ShieldCheck size={15} />
                <span>{t.guard.repairPassConfirmBtn}</span>
              </button>
            </form>
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 8: Backup Unlock Setup Wizard ==================== */}
      {backupWizardVault && (
        <div
          className="ok-backdrop"
          onClick={() => {
            setBackupWizardVault(null);
            setWizardError(null);
          }}
          role="dialog"
          aria-modal="true"
          aria-label={t.guard.backupWizardTitle(backupWizardVault.index)}
          data-testid="backup-wizard-modal"
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">{t.guard.backupWizardTitle(backupWizardVault.index)}</h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => {
                  setBackupWizardVault(null);
                  setWizardError(null);
                }}
                aria-label={t.common.close}
              >
                <X size={16} />
              </button>
            </div>
            <p className="muted" style={{ margin: 0 }}>{t.guard.backupWizardSub}</p>

            {/* Option 1: Pair Mobile Guard */}
            <div className="woov-wizard-card">
              <strong>{t.guard.wizardPairGuardTitle}</strong>
              <p>{t.guard.wizardPairGuardSub}</p>
              <button
                type="button"
                className="ok-btn ok-btn-sm ok-btn-primary"
                style={{ alignSelf: "flex-start" }}
                onClick={() => {
                  setBackupWizardVault(null);
                  void handleStartPairing();
                }}
              >
                <Smartphone size={13} />
                <span>{t.guard.pairBtn}</span>
              </button>
            </div>

            {/* Option 2: Export & Verify Local .woov */}
            <div className="woov-wizard-card">
              <strong>{t.guard.wizardLocalBackupTitle}</strong>
              <p>{t.guard.wizardLocalBackupSub}</p>
              <div className="ok-row-right" style={{ justifyContent: "flex-start", flexWrap: "wrap", gap: 8 }}>
                <button
                  type="button"
                  className="ok-btn ok-btn-sm ok-btn-secondary"
                  onClick={() => void handleExportBackup()}
                >
                  <Download size={13} />
                  <span>{t.guard.wizardLocalExportBtn}</span>
                </button>
                <label className="ok-chip" style={{ cursor: "pointer" }}>
                  <Upload size={11} style={{ marginRight: 4 }} />
                  {t.guard.wizardLocalFileLabel}
                  <input
                    type="file"
                    accept=".woov,.json,application/json"
                    style={{ display: "none" }}
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      if (f) void f.text().then((txt) => setWizardBackupJson(txt));
                      e.target.value = "";
                    }}
                  />
                </label>
              </div>
              <textarea
                className="ok-textarea"
                style={{ minHeight: 56, fontSize: 11.5 }}
                placeholder={t.auth.backupPastePlaceholder}
                value={wizardBackupJson}
                onChange={(e) => setWizardBackupJson(e.target.value)}
              />
              <input
                className="ok-input ok-input-sm"
                type="password"
                placeholder={t.guard.wizardLocalPassLabel}
                value={wizardPassInput}
                onChange={(e) => setWizardPassInput(e.target.value)}
              />
              <button
                type="button"
                className="ok-btn ok-btn-sm ok-btn-secondary"
                style={{ alignSelf: "flex-start" }}
                disabled={!!busyAction || !wizardBackupJson.trim() || !wizardPassInput}
                onClick={() => void handleConfirmLocalBackupWizard()}
              >
                {t.guard.wizardLocalVerifyBtn}
              </button>
            </div>

            {/* Option 3: Advanced Skip (Disk-Only Risk) */}
            <div className="woov-wizard-card" style={{ borderColor: "rgba(245, 165, 36, 0.45)" }}>
              <strong>{t.guard.wizardDiskOnlyTitle}</strong>
              <p>{t.guard.wizardDiskOnlySub}</p>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <input
                  className="ok-input ok-input-sm mono"
                  data-testid="wizard-disk-only-input"
                  type="text"
                  placeholder={t.guard.wizardDiskOnlyPlaceholder}
                  value={wizardDiskOnlyPhrase}
                  onChange={(e) => {
                    setWizardDiskOnlyPhrase(e.target.value);
                    if (wizardError) setWizardError(null);
                  }}
                />
                <button
                  type="button"
                  className="ok-btn ok-btn-sm ok-btn-amber"
                  data-testid="wizard-disk-only-confirm-btn"
                  disabled={!!busyAction || wizardDiskOnlyPhrase.trim().toUpperCase() !== "DISK ONLY"}
                  onClick={() => void handleConfirmDiskOnlyWizard()}
                >
                  {t.guard.wizardDiskOnlyConfirmBtn}
                </button>
              </div>
            </div>

            {wizardError && (
              <div className="ok-warn-strip" role="alert" data-testid="wizard-error">
                {wizardError}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
