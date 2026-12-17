import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { ccc } from "@ckb-ccc/core";
import {
  ArrowDownLeft,
  ArrowUpRight,
  Check,
  Copy,
  Cpu,
  ExternalLink,
  Eye,
  EyeOff,
  Globe,
  Moon,
  Plus,
  RefreshCw,
  Settings,
  Sun,
  Wallet,
  X,
  Zap,
} from "lucide-react";
import {
  DEFAULT_SPONSOR_PRIVKEY,
  DEVNET_ACCOUNT_1_ADDRESS,
  broadcastSponsoredPartialTx,
  buildVaultLockScript,
  createNetworkClient,
  fetchVaultChainStatus,
  finalizeAndBroadcastSweep,
  formatCkb,
  fundVaultFromSponsor,
  getSponsorBalance,
  getTxStatus,
  prepareSweepTx,
  vaultLockToAddress,
  waitForTxCommitted,
  type PreparedSweepTx,
} from "./ckb";
import { ChainInspector } from "./components/ChainInspector";
import { CopyButton } from "./components/CopyButton";
import { HoldToSignButton } from "./components/HoldToSignButton";
import { QrCodeBox } from "./components/QrCodeBox";
import {
  PREVIEW_DEPLOYMENTS,
  PREVIEW_SPONSOR_ADDRESS,
  PREVIEW_SPONSOR_BALANCE,
  PREVIEW_TIP_BLOCK,
  buildPreviewDigest,
  buildPreviewDualInspection,
  createInitialPreviewState,
  isBrowserPreview,
  previewToSnapshot,
  type PreviewVaultState,
} from "./previewMock";
import type {
  BurnRecord,
  DeploymentConfig,
  DualChainInspection,
  SighashMode,
  SignVaultResult,
  TxOnChainStatus,
  VaultChainStatus,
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

function truncateMiddle(value: string, head = 10, tail = 6): string {
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

export function App() {
  const previewMode = isBrowserPreview();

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
  const [wallet, setWallet] = useState<WalletSnapshot | null>(null);
  const [vaultViews, setVaultViews] = useState<VaultView[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

  // Dev-only browser preview store (inactive inside real Tauri desktop runtime)
  const [previewStore, setPreviewStore] = useState<Record<VaultVariant, PreviewVaultState[]>>(
    createInitialPreviewState,
  );
  const [previewSponsorBal, setPreviewSponsorBal] = useState<bigint>(PREVIEW_SPONSOR_BALANCE);

  const [sponsorPrivKey, setSponsorPrivKey] = useState<string>(DEFAULT_SPONSOR_PRIVKEY);
  const [sponsorInfo, setSponsorInfo] = useState<{
    address: string;
    balanceShannons: bigint;
  } | null>(null);

  const [destAddress, setDestAddress] = useState<string>("");
  const [fundAmount, setFundAmount] = useState<string>("150");
  const [sighashMode, setSighashMode] = useState<SighashMode>("partial");
  const [partialInitFee, setPartialInitFee] = useState<string>("2000");
  const [bumpFeeInput, setBumpFeeInput] = useState<string>("500000");
  const [speedupTarget, setSpeedupTarget] = useState<BurnRecord | null>(null);

  const [prepared, setPrepared] = useState<PreparedSweepTx | null>(null);
  const [dualInspection, setDualInspection] = useState<DualChainInspection | null>(null);
  const [burnedTxStatus, setBurnedTxStatus] = useState<TxOnChainStatus>("unknown");
  const [revealSeed, setRevealSeed] = useState<boolean>(false);
  const [seedInput, setSeedInput] = useState<string>("");
  const [copiedHeroAddr, setCopiedHeroAddr] = useState<boolean>(false);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("wots-vault-theme", theme);
    } catch {
      // Ignore storage errors
    }
  }, [theme]);

  useEffect(() => {
    if (activeSheet === "none") return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setActiveSheet("none");
        setSendStep("form");
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [activeSheet]);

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
      sponsorKey: string,
    ) => {
      const [tip, sponsor] = await Promise.all([
        ckbClient.getTip(),
        getSponsorBalance(ckbClient, sponsorKey).catch(() => null),
      ]);
      setTipBlock(tip.toString());
      setSponsorInfo(sponsor);
      if (sponsor) {
        setDestAddress((prev) => prev || sponsor.address);
      }

      const views = await Promise.all(
        snap.vaults.map(async (v) => {
          const lockScript = buildVaultLockScript(v.lockArgsHex, dep);
          const address = vaultLockToAddress(lockScript, ckbClient);
          const { status, liveCells } = await fetchVaultChainStatus(
            ckbClient,
            lockScript,
            v.burnRecord !== null,
          );
          return {
            ...v,
            address,
            chainStatus: status,
            liveCells,
          };
        }),
      );
      setVaultViews(views);
    },
    [],
  );

  useEffect(() => {
    if (previewMode) {
      setDeployments(PREVIEW_DEPLOYMENTS);
      setSelectedNetwork("testnet");
      setSelectedVariant("wots-c");
      setDestAddress(PREVIEW_SPONSOR_ADDRESS);
      return;
    }

    void (async () => {
      try {
        const list = await invoke<DeploymentConfig[]>("get_deployments");
        setDeployments(list);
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
    setSponsorInfo({
      address: PREVIEW_SPONSOR_ADDRESS,
      balanceShannons: previewSponsorBal,
    });
  }, [previewMode, activeDeployment, selectedVariant, selectedNetwork, previewStore, previewSponsorBal]);

  useEffect(() => {
    if (previewMode || !activeDeployment) return;
    let cancelled = false;

    void (async () => {
      try {
        setBusyAction(
          `正在连接 ${activeDeployment.network === "testnet" ? "Pudge Testnet" : "Devnet"}...`,
        );
        setPrepared(null);
        setDualInspection(null);
        const [snap, ckbClient] = await Promise.all([
          invoke<WalletSnapshot>("load_wallet", { variant: selectedVariant }),
          createNetworkClient(activeDeployment),
        ]);
        if (cancelled) return;
        setClient(ckbClient);
        setWallet(snap);
        await syncChain(snap, activeDeployment, ckbClient, sponsorPrivKey);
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
  }, [previewMode, activeDeployment, selectedVariant, sponsorPrivKey, syncChain]);

  const selectedVault = useMemo(
    () => vaultViews.find((v) => v.index === selectedIndex) ?? vaultViews[0] ?? null,
    [vaultViews, selectedIndex],
  );

  // Sync burned status & inspector digest on vault switch
  useEffect(() => {
    setPrepared(null);
    setSendStep("form");
    const burn = selectedVault?.burnRecord;

    if (!burn) {
      setBurnedTxStatus("unknown");
      if (navPage === "inspector" && selectedVault) {
        const sampleDigest = buildPreviewDigest(selectedVault.index, sighashMode);
        if (previewMode) {
          setDualInspection(buildPreviewDualInspection(sampleDigest, sighashMode === "partial", 1389));
        } else {
          void invoke<DualChainInspection>("inspect_dual_chains", {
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
          status: previewStatus ?? "committed",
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
      setNotice({ kind: "ok", text: `已同步最新链上视图 (Tip #${tipBlock})` });
      return;
    }
    if (!activeDeployment || !client) return;
    try {
      setBusyAction("正在同步链上状态...");
      const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
        variant: selectedVariant,
      });
      setWallet(freshWallet);
      await syncChain(freshWallet, activeDeployment, client, sponsorPrivKey);
      if (selectedVault?.burnRecord?.txHash) {
        const st = await getTxStatus(client, selectedVault.burnRecord.txHash);
        setBurnedTxStatus(st);
      }
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateVault = async () => {
    if (previewMode) {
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
      setSelectedIndex(nextIdx);
      setNavPage("assets");
      setNotice({ kind: "ok", text: `已新建一次性保险库 #${nextIdx}` });
      return;
    }

    if (!activeDeployment || !client) return;
    try {
      setBusyAction("正在派生新的 One-Off 保险库...");
      const snap = await invoke<WalletSnapshot>("create_next_vault", {
        variant: selectedVariant,
      });
      setWallet(snap);
      const newest = snap.vaults[snap.vaults.length - 1];
      setSelectedIndex(newest.index);
      setNavPage("assets");
      await syncChain(snap, activeDeployment, client, sponsorPrivKey);
      setNotice({ kind: "ok", text: `已新建一次性保险库 #${newest.index}` });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleFundFromSponsor = async () => {
    if (!selectedVault || !activeDeployment) return;
    if (selectedVault.chainStatus.lifecycle === "BURNED") {
      setNotice({
        kind: "err",
        text: "该保险库已归档销毁，禁止再次向旧地址转入资金。",
      });
      return;
    }
    const amt = Number(fundAmount);
    if (!Number.isFinite(amt) || amt < 61) {
      setNotice({ kind: "err", text: "转入金额需至少 61 CKB（Cell 最小存储容量）" });
      return;
    }

    if (previewMode) {
      const addShannons = BigInt(Math.round(amt * 100_000_000));
      setPreviewSponsorBal((b) => (b > addShannons ? b - addShannons : b));
      setPreviewStore((prev) => ({
        ...prev,
        [selectedVariant]: prev[selectedVariant].map((item) =>
          item.info.index === selectedVault.index
            ? {
                ...item,
                chainStatus: {
                  ...item.chainStatus,
                  lifecycle: "FUNDED",
                  balanceShannons: item.chainStatus.balanceShannons + addShannons,
                  liveCellCount: item.chainStatus.liveCellCount + 1,
                },
              }
            : item,
        ),
      }));
      setActiveSheet("none");
      setNotice({ kind: "ok", text: `已向保险库 #${selectedVault.index} 转入 ${amt} CKB` });
      return;
    }

    if (!client || !wallet) return;
    try {
      const timeoutMs = activeDeployment.network === "testnet" ? 180_000 : 30_000;
      setBusyAction(`正在从 Sponsor 向保险库 #${selectedVault.index} 转入 ${amt} CKB...`);
      const { txHash, status } = await fundVaultFromSponsor(
        client,
        sponsorPrivKey,
        selectedVault.address,
        amt,
        true,
        timeoutMs,
      );
      await syncChain(wallet, activeDeployment, client, sponsorPrivKey);
      setActiveSheet("none");
      setNotice({
        kind: "ok",
        text:
          status === "committed"
            ? `注资已上链确认：${txHash}`
            : `注资交易已广播 (${status})：${txHash}`,
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePrepareSendStep = async () => {
    if (!selectedVault || !activeDeployment) return;
    if (!destAddress.trim()) {
      setNotice({ kind: "err", text: "请先输入收款地址" });
      return;
    }

    if (previewMode) {
      const digest = buildPreviewDigest(selectedVault.index, sighashMode);
      const total = selectedVault.chainStatus.balanceShannons;
      const fee = sighashMode === "partial" ? 0n : 116_400n;
      const out = total - fee;
      setPrepared({
        tx: {} as ccc.Transaction,
        txHash: digest,
        messageDigestHex: digest,
        sighashMode,
        feeShannons: fee,
        outputShannons: out,
        groupIndices: [0],
        partialInputs:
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
            : [],
      });
      setDualInspection(buildPreviewDualInspection(digest, sighashMode === "partial", 1389));
      setSendStep("confirm");
      return;
    }

    if (!client) return;
    try {
      setBusyAction("正在构造交易与签名摘要...");
      const prep = await prepareSweepTx(
        client,
        activeDeployment,
        selectedVault.liveCells,
        destAddress,
        sighashMode,
      );
      const dual = await invoke<DualChainInspection>("inspect_dual_chains", {
        index: selectedVault.index,
        messageDigestHex: prep.messageDigestHex,
        partial: sighashMode === "partial",
      });
      setPrepared(prep);
      setDualInspection(dual);
      setSendStep("confirm");
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmSignAndSend = async () => {
    if (!selectedVault || !prepared || !activeDeployment) return;
    if (selectedVault.chainStatus.lifecycle === "BURNED") {
      setNotice({ kind: "err", text: "保险库已归档，拒绝二次签名。" });
      return;
    }

    if (previewMode) {
      const initFee = Number(partialInitFee || "2000");
      const isPartial = prepared.sighashMode === "partial";
      const simTxHash = isPartial
        ? "0x36e39815cad7c5bd7e265939aa7e3dfc60a428a790f89463a3264a90dbe19da7"
        : "0xcfd33ba63017490e24e0690a14e76bf6b5c532650a8b4a8f55ebef32e16e34b8";
      const burnRecord: BurnRecord = {
        index: selectedVault.index,
        messageDigestHex: prepared.messageDigestHex,
        txHash: simTxHash,
        destination: destAddress.trim(),
        cycles: isPartial ? 11_444_597 : 9_793_226,
        witnessBytes:
          selectedVariant === "wots-c" ? (isPartial ? 293 : 292) : isPartial ? 2177 : 2176,
        signedAtUnix: Math.floor(Date.now() / 1000),
        variant: selectedVariant,
        sighashMode: prepared.sighashMode,
        witnessLockHex: `0x${isPartial ? "01" : ""}${"ab".repeat(selectedVariant === "wots-c" ? 292 : 2176)}`,
        ctr: selectedVariant === "wots-c" ? 1389 : null,
        bumpCount: 0,
        lastFeeShannons: isPartial ? initFee : Number(prepared.feeShannons),
        partialInputs: prepared.partialInputs,
        partialOutputShannons: isPartial ? prepared.outputShannons.toString() : null,
      };
      setPreviewStore((prev) => ({
        ...prev,
        [selectedVariant]: prev[selectedVariant].map((item) =>
          item.info.index === selectedVault.index
            ? {
                ...item,
                info: { ...item.info, burnRecord },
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
      setPrepared(null);
      setActiveSheet("none");
      setSendStep("form");
      setNotice({
        kind: "ok",
        text: isPartial
          ? `已签发并冻结 293 B 签名，交易确认中（支持随时免重签加速）`
          : `转出交易已签名并上链确认：${simTxHash}`,
      });
      return;
    }

    if (!client) return;

    try {
      const initFee = BigInt(partialInitFee || "2000");
      if (prepared.sighashMode === "partial" && initFee < 1_000n) {
        setNotice({ kind: "err", text: "初始手续费需至少 1,000 shannons" });
        return;
      }

      setBusyAction(`正在签署并锁定销毁保险库 #${selectedVault.index}...`);
      const signRes = await invoke<SignVaultResult>("sign_vault_tx", {
        variant: selectedVariant,
        sighashMode: prepared.sighashMode,
        index: selectedVault.index,
        messageDigestHex: prepared.messageDigestHex,
        txHash: prepared.txHash,
        destination: destAddress.trim(),
        partialInputs: prepared.partialInputs,
        partialOutputShannons:
          prepared.sighashMode === "partial" ? prepared.outputShannons.toString() : null,
        feeShannons:
          prepared.sighashMode === "partial" ? Number(initFee) : Number(prepared.feeShannons),
      });

      if (prepared.sighashMode === "partial") {
        setBusyAction("正在通过 Sponsor 广播 Partial Sighash 交易...");
        const res = await broadcastSponsoredPartialTx(
          client,
          activeDeployment,
          prepared.partialInputs,
          destAddress.trim(),
          prepared.outputShannons,
          signRes.witnessLockHex,
          sponsorPrivKey,
          initFee,
        );
        await invoke("update_burn_receipt", {
          variant: selectedVariant,
          index: selectedVault.index,
          txHash: res.txHash,
          cycles: res.cycles,
          feeShannons: Number(res.feeShannons),
          incrementBump: false,
        });
        const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
          variant: selectedVariant,
        });
        setWallet(freshWallet);
        await syncChain(freshWallet, activeDeployment, client, sponsorPrivKey);
        const st = await getTxStatus(client, res.txHash);
        setBurnedTxStatus(st);
        setPrepared(null);
        setActiveSheet("none");
        setSendStep("form");
        setNotice({
          kind: "ok",
          text: `交易已广播 (${st})：${res.txHash}（${res.cycles?.toLocaleString() ?? "?"} cycles）`,
        });
      } else {
        setBusyAction("正在估算 Cycles 并等待链上确认...");
        const timeoutMs = activeDeployment.network === "testnet" ? 180_000 : 30_000;
        const { txHash, cycles, status } = await finalizeAndBroadcastSweep(
          client,
          prepared,
          signRes.witnessLockHex,
          true,
          timeoutMs,
        );
        await invoke("update_burn_receipt", {
          variant: selectedVariant,
          index: selectedVault.index,
          txHash,
          cycles,
          feeShannons: Number(prepared.feeShannons),
          incrementBump: false,
        });
        const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
          variant: selectedVariant,
        });
        setWallet(freshWallet);
        await syncChain(freshWallet, activeDeployment, client, sponsorPrivKey);
        setBurnedTxStatus(status);
        setPrepared(null);
        setActiveSheet("none");
        setSendStep("form");
        setNotice({
          kind: "ok",
          text: `交易已广播 (${status})：${txHash}（${cycles?.toLocaleString() ?? "?"} cycles）`,
        });
      }
    } catch (err) {
      const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
        variant: selectedVariant,
      }).catch(() => null);
      if (freshWallet && activeDeployment && client) {
        setWallet(freshWallet);
        await syncChain(freshWallet, activeDeployment, client, sponsorPrivKey).catch(() => {});
      }
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleConfirmBumpFee = async () => {
    const burn = speedupTarget ?? selectedVault?.burnRecord;
    if (!burn) return;

    const feeShannons = BigInt(bumpFeeInput || "0");
    const currentFee = BigInt(burn.lastFeeShannons ?? 0);
    if (feeShannons <= currentFee) {
      setNotice({
        kind: "err",
        text: `新矿工费 (${feeShannons.toLocaleString()} shannons) 必须高于当前 (${currentFee.toLocaleString()} shannons)`,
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
        text: `交易加速成功 (${nextStatus})！复用同一份 ${burn.witnessBytes} B 冻结签名，矿工费提升至 ${feeShannons.toLocaleString()} shannons。`,
      });
      return;
    }

    if (!client || !activeDeployment) return;
    if (!burn.witnessLockHex || !burn.partialOutputShannons || burn.partialInputs.length === 0) {
      setNotice({ kind: "err", text: "缺少已冻结的 Partial Sighash 载荷，无法加速。" });
      return;
    }

    try {
      setBusyAction(
        `正在复用冻结签名将矿工费提升至 ${feeShannons.toLocaleString()} shannons...`,
      );
      const res = await broadcastSponsoredPartialTx(
        client,
        activeDeployment,
        burn.partialInputs,
        burn.destination,
        BigInt(burn.partialOutputShannons),
        burn.witnessLockHex,
        sponsorPrivKey,
        feeShannons,
      );

      await invoke("update_burn_receipt", {
        variant: burn.variant,
        index: burn.index,
        txHash: res.txHash,
        cycles: res.cycles,
        feeShannons: Number(res.feeShannons),
        incrementBump: true,
      });

      const freshWallet = await invoke<WalletSnapshot>("load_wallet", {
        variant: selectedVariant,
      });
      setWallet(freshWallet);

      const postStatus = await waitForTxCommitted(
        client,
        res.txHash,
        activeDeployment.network === "testnet" ? 20_000 : 10_000,
      ).catch(() => "pending" as const);
      await syncChain(freshWallet, activeDeployment, client, sponsorPrivKey);
      const latestSt =
        postStatus === "committed" ? "committed" : await getTxStatus(client, res.txHash);
      setBurnedTxStatus(latestSt);
      setActiveSheet("none");
      setSpeedupTarget(null);
      setNotice({
        kind: "ok",
        text: `交易加速成功 (${latestSt})：${res.txHash}（${res.cycles?.toLocaleString() ?? "?"} cycles）`,
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleImportSeed = async () => {
    if (previewMode || !activeDeployment || !client) return;
    try {
      setBusyAction("正在导入 Master Seed...");
      const snap = await invoke<WalletSnapshot>("import_master_seed", {
        seedHex: seedInput,
        variant: selectedVariant,
      });
      setWallet(snap);
      setSelectedIndex(0);
      setSeedInput("");
      await syncChain(snap, activeDeployment, client, sponsorPrivKey);
      setNotice({ kind: "ok", text: "已导入 Master Seed 并重建保险库派生视图" });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleResetWallet = async () => {
    if (previewMode || !activeDeployment || !client) return;
    try {
      setBusyAction("正在生成新随机 Master Seed...");
      const snap = await invoke<WalletSnapshot>("reset_new_wallet", {
        variant: selectedVariant,
      });
      setWallet(snap);
      setSelectedIndex(0);
      await syncChain(snap, activeDeployment, client, sponsorPrivKey);
      setNotice({ kind: "ok", text: "已生成全新钱包种子" });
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

  const canSpeedupSelected = Boolean(
    selectedVault?.burnRecord &&
      selectedVault.burnRecord.sighashMode === "partial" &&
      selectedVault.burnRecord.witnessLockHex &&
      selectedVault.burnRecord.partialInputs.length > 0 &&
      burnedTxStatus !== "committed",
  );

  const selectedBadge = (() => {
    if (!selectedVault) return { cls: "ok-badge-unused", label: "" };
    if (selectedVault.chainStatus.lifecycle === "FUNDED") {
      return { cls: "ok-badge-funded", label: "可用" };
    }
    if (selectedVault.chainStatus.lifecycle === "UNUSED") {
      return { cls: "ok-badge-unused", label: "待注资" };
    }
    if (burnedTxStatus === "pending" || burnedTxStatus === "proposed") {
      return { cls: "ok-badge-pending", label: "确认中" };
    }
    return { cls: "ok-badge-burned", label: "已归档" };
  })();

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
            <span className="ok-brand-name">WOTS Vault</span>
          </div>

          <button
            type="button"
            className="ok-net-btn"
            onClick={handleToggleNetwork}
            title="切换网络（Testnet / Devnet）"
          >
            <Globe size={11} />
            <span>{selectedNetwork === "testnet" ? "Testnet" : "Devnet"}</span>
          </button>
        </div>

        <nav className="ok-nav" aria-label="主导航">
          <button
            type="button"
            className={`ok-nav-item ${navPage === "assets" ? "ok-nav-active" : ""}`}
            onClick={() => setNavPage("assets")}
          >
            <Wallet size={16} strokeWidth={1.9} />
            <span>资产</span>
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
            <span>原理</span>
          </button>
          <button
            type="button"
            className={`ok-nav-item ${navPage === "settings" ? "ok-nav-active" : ""}`}
            onClick={() => setNavPage("settings")}
          >
            <Settings size={16} strokeWidth={1.9} />
            <span>设置</span>
          </button>
        </nav>

        <div className="ok-rail-section">
          <div className="ok-rail-head">
            <span>一次性保险库</span>
            <button
              type="button"
              className="ok-icon-btn"
              onClick={handleCreateVault}
              disabled={!!busyAction}
              title="新建一次性保险库"
              aria-label="新建一次性保险库"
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
              const isPending =
                v.chainStatus.lifecycle === "BURNED" && (pSt === "pending" || pSt === "proposed");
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
                    <span>保险库 #{v.index}</span>
                  </span>
                  <span className="ok-vault-bal num-tabular">
                    {formatCkb(v.chainStatus.balanceShannons)} CKB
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
                {previewMode ? " · 预览" : ""}
              </span>
            </span>
            <button
              type="button"
              className="ok-icon-btn"
              onClick={handleRefresh}
              disabled={!!busyAction}
              title="刷新状态"
              aria-label="刷新状态"
            >
              <RefreshCw size={12} strokeWidth={2.1} />
            </button>
          </div>

          <button
            type="button"
            className="ok-nav-item"
            onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            <span>{theme === "dark" ? "切换浅色外观" : "切换深色外观"}</span>
          </button>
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
              aria-label="关闭通知"
            >
              <X size={14} />
            </button>
          </div>
        )}

        {busyAction && <div className="ok-busy">{busyAction}</div>}

        {/* ==================== PAGE 1: 资产 ==================== */}
        {navPage === "assets" && (
          <main className="ok-container">
            {selectedVault ? (
              <>
                <section className="ok-hero">
                  <div className="ok-hero-meta">
                    <div className="ok-account-line">
                      <span className="ok-account-title">保险库 #{selectedVault.index}</span>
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
                      <span className={`ok-badge ${selectedBadge.cls}`}>
                        {selectedBadge.label}
                      </span>
                      <span className="ok-badge ok-badge-muted">
                        {selectedVault.variant === "wots-c" ? "v2 WOTS+C" : "v1 RFC 8391"}
                      </span>
                    </div>
                  </div>

                  <div className="ok-balance-block">
                    <div className="ok-balance-hero num-tabular">
                      {formatCkb(selectedVault.chainStatus.balanceShannons)}
                      <span>CKB</span>
                    </div>
                    <div className="ok-balance-sub num-tabular">
                      {selectedVault.chainStatus.lifecycle === "UNUSED" &&
                        "全新一次性量子地址 · 尚未接收资金"}
                      {selectedVault.chainStatus.lifecycle === "FUNDED" &&
                        `${selectedVault.chainStatus.liveCellCount} 个 Live Cell · 一次性私钥仅允许扫空 1 次`}
                      {selectedVault.chainStatus.lifecycle === "BURNED" &&
                        (burnedTxStatus === "pending" || burnedTxStatus === "proposed"
                          ? "已签名广播 · 等待打包确认（支持免重签加速）"
                          : "已签发并销毁私钥 · 资金已转出")}
                    </div>
                  </div>

                  <div className="ok-action-row">
                    <button
                      type="button"
                      className="ok-btn ok-btn-primary"
                      disabled={selectedVault.chainStatus.lifecycle !== "FUNDED" || !!busyAction}
                      onClick={() => {
                        setPrepared(null);
                        setSendStep("form");
                        setActiveSheet("send");
                      }}
                    >
                      <ArrowUpRight size={15} strokeWidth={2.2} />
                      <span>发送</span>
                    </button>

                    <button
                      type="button"
                      className="ok-btn ok-btn-secondary"
                      disabled={selectedVault.chainStatus.lifecycle === "BURNED" || !!busyAction}
                      onClick={() => setActiveSheet("receive")}
                    >
                      <ArrowDownLeft size={15} strokeWidth={2.1} />
                      <span>收款</span>
                    </button>

                    {canSpeedupSelected && selectedVault.burnRecord && (
                      <button
                        type="button"
                        className="ok-btn ok-btn-amber"
                        disabled={!!busyAction}
                        onClick={() => openSpeedupFor(selectedVault.burnRecord!)}
                      >
                        <Zap size={14} strokeWidth={2.2} />
                        <span>加速交易</span>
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
                      <span>查看原理</span>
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
                    资产
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={homeTab === "vaults"}
                    className={`ok-tab ${homeTab === "vaults" ? "ok-tab-active" : ""}`}
                    onClick={() => setHomeTab("vaults")}
                  >
                    全部保险库 ({vaultViews.length})
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={homeTab === "activity"}
                    className={`ok-tab ${homeTab === "activity" ? "ok-tab-active" : ""}`}
                    onClick={() => setHomeTab("activity")}
                  >
                    交易记录 ({activityItems.length})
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
                              {selectedVault.chainStatus.liveCellCount} Live Cell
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
                            {selectedNetwork === "testnet" ? "Pudge Testnet" : "Local Devnet"}
                          </div>
                        </div>
                      </div>
                    </div>

                    {selectedVault.chainStatus.lifecycle === "UNUSED" && (
                      <div className="ok-list-row">
                        <div className="ok-row-left">
                          <div>
                            <div className="ok-row-title">尚未收到任何资产</div>
                            <div className="ok-row-sub">
                              点击「收款」获取二维码，或通过 Sponsor 热钱包直接注资。
                            </div>
                          </div>
                        </div>
                        <button
                          type="button"
                          className="ok-btn ok-btn-sm ok-btn-secondary"
                          onClick={() => setActiveSheet("receive")}
                        >
                          获取收款地址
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
                              <span>一次性 Sweep 转出</span>
                              <span
                                className={`ok-badge ${
                                  burnedTxStatus === "committed"
                                    ? "ok-badge-funded"
                                    : burnedTxStatus === "pending" || burnedTxStatus === "proposed"
                                      ? "ok-badge-pending"
                                      : "ok-badge-muted"
                                }`}
                              >
                                {burnedTxStatus === "committed" ? "已确认" : burnedTxStatus}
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
                                  <span>已加速 {selectedVault.burnRecord.bumpCount} 次</span>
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
                              加速
                            </button>
                          )}
                          {explorerTxUrl(selectedVault.burnRecord.txHash) && (
                            <a
                              className="ok-link"
                              href={explorerTxUrl(selectedVault.burnRecord.txHash) ?? "#"}
                              target="_blank"
                              rel="noreferrer"
                            >
                              <span>浏览器</span>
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
                    {vaultViews.map((v) => (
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
                              <span>保险库 #{v.index}</span>
                              <span
                                className={`ok-badge ${
                                  v.chainStatus.lifecycle === "FUNDED"
                                    ? "ok-badge-funded"
                                    : v.chainStatus.lifecycle === "BURNED"
                                      ? "ok-badge-burned"
                                      : "ok-badge-unused"
                                }`}
                              >
                                {v.chainStatus.lifecycle === "FUNDED"
                                  ? "可用"
                                  : v.chainStatus.lifecycle === "BURNED"
                                    ? "已归档"
                                    : "待注资"}
                              </span>
                            </div>
                            <div className="ok-row-sub mono">
                              {truncateMiddle(v.address, 14, 10)}
                            </div>
                          </div>
                        </div>

                        <div className="ok-row-right" onClick={(e) => e.stopPropagation()}>
                          <CopyButton value={v.address} label="复制" compact />
                          <div className="ok-row-amount num-tabular">
                            {formatCkb(v.chainStatus.balanceShannons)} CKB
                          </div>
                        </div>
                      </div>
                    ))}

                    <div className="ok-list-row">
                      <span className="ok-row-sub">每个一次性保险库仅限签名转出 1 次，安全隔离不复用。</span>
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-secondary"
                        onClick={handleCreateVault}
                        disabled={!!busyAction}
                      >
                        <Plus size={13} />
                        <span>新建一次性保险库</span>
                      </button>
                    </div>
                  </div>
                )}

                {homeTab === "activity" && (
                  <div className="ok-list">
                    {activityItems.length === 0 ? (
                      <div className="ok-empty-line">当前暂无已签发的交易记录</div>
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
                                  保险库 #{record.index} → {truncateMiddle(record.destination, 8, 6)}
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
                                  {status === "committed" ? "已确认" : status}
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
                            {record.sighashMode === "partial" &&
                              record.witnessLockHex &&
                              record.partialInputs.length > 0 &&
                              status !== "committed" && (
                                <button
                                  type="button"
                                  className="ok-btn ok-btn-sm ok-btn-amber"
                                  onClick={() => openSpeedupFor(record)}
                                >
                                  加速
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
                              链图
                            </button>
                            {explorerTxUrl(record.txHash) && (
                              <a
                                className="ok-link"
                                href={explorerTxUrl(record.txHash) ?? "#"}
                                target="_blank"
                                rel="noreferrer"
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
              <div className="ok-empty-line">正在载入保险库...</div>
            )}
          </main>
        )}

        {/* ==================== PAGE 2: 原理 ==================== */}
        {navPage === "inspector" && (
          <main className="ok-container">
            <div className="ok-page-head">
              <div>
                <h1 className="ok-page-title">抗量子哈希链原理透视</h1>
                <p className="muted">
                  点选下方任意一条链，直观查看私钥签名步数与 CKB-VM 链上恢复验签过程。
                </p>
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
                    保险库 #{v.index}
                    {v.burnRecord ? " (实签)" : ""}
                  </button>
                ))}
              </div>
            </div>

            {dualInspection ? (
              <ChainInspector
                dual={dualInspection}
                activeVariant={selectedVariant}
                sighashMode={
                  selectedVault?.burnRecord?.sighashMode ?? prepared?.sighashMode ?? sighashMode
                }
                actualCycles={selectedVault?.burnRecord?.cycles}
                lockArgsHex={selectedVault?.lockArgsHex}
              />
            ) : (
              <div className="ok-empty-line">正在计算双版本哈希链映射...</div>
            )}
          </main>
        )}

        {/* ==================== PAGE 3: 设置 ==================== */}
        {navPage === "settings" && (
          <main className="ok-container">
            <div className="ok-page-head">
              <h1 className="ok-page-title">钱包与协议设置</h1>
            </div>

            <section className="ok-settings-group">
              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>网络环境</strong>
                  <span>切换 CKB Pudge Testnet 公网与本地 offckb Devnet</span>
                </div>
                <div className="segmented">
                  {availableNetworks.map((net) => (
                    <button
                      key={net}
                      type="button"
                      className={`seg-btn ${selectedNetwork === net ? "seg-active" : ""}`}
                      onClick={() => handleSelectNetwork(net)}
                    >
                      {net === "testnet" ? "Pudge Testnet" : "Local Devnet"}
                    </button>
                  ))}
                </div>
              </div>

              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>Lock 协议版本</strong>
                  <span>Testnet 主力部署 v2 Type ID；Devnet 可对比 v1</span>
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
                  <button
                    type="button"
                    className={`seg-btn ${selectedVariant === "wots-plus" ? "seg-active" : ""}`}
                    onClick={() => setSelectedVariant("wots-plus")}
                    disabled={!availableVariantsForNetwork.has("wots-plus")}
                  >
                    v1 RFC 8391 (2,144 B)
                  </button>
                </div>
              </div>

              {activeDeployment && (
                <div className="ok-setting-row">
                  <div className="ok-setting-label">
                    <strong>合约 Type ID code_hash</strong>
                    <span className="mono">{activeDeployment.codeHash}</span>
                  </div>
                  <div className="ok-row-right">
                    <CopyButton value={activeDeployment.codeHash} label="复制" compact />
                    {activeDeployment.explorerTxBaseUrl && (
                      <a
                        className="ok-link"
                        href={`${activeDeployment.explorerTxBaseUrl}${activeDeployment.depTxHash}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        <span>部署交易</span>
                        <ExternalLink size={11} />
                      </a>
                    )}
                  </div>
                </div>
              )}

              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>外观模式</strong>
                  <span>支持高对比哑光深色与清爽浅色模式</span>
                </div>
                <div className="segmented">
                  <button
                    type="button"
                    className={`seg-btn ${theme === "dark" ? "seg-active" : ""}`}
                    onClick={() => setTheme("dark")}
                  >
                    深色
                  </button>
                  <button
                    type="button"
                    className={`seg-btn ${theme === "light" ? "seg-active" : ""}`}
                    onClick={() => setTheme("light")}
                  >
                    浅色
                  </button>
                </div>
              </div>
            </section>

            <section className="ok-settings-group">
              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>Sponsor 手续费热钱包</strong>
                  <span className="mono">
                    {sponsorInfo ? sponsorInfo.address : "-"}
                  </span>
                </div>
                <div className="ok-row-right num-tabular">
                  <span>{sponsorInfo ? `${formatCkb(sponsorInfo.balanceShannons)} CKB` : "-"}</span>
                  {sponsorInfo && <CopyButton value={sponsorInfo.address} label="复制" compact />}
                </div>
              </div>

              <div className="ok-setting-row">
                <div className="ok-setting-label">
                  <strong>Sponsor Secp256k1 私钥（仅内存）</strong>
                  <span>用于支付 Partial Sighash 矿工费与快速测试注资</span>
                </div>
                <div className="ok-row-right">
                  <input
                    className="ok-input ok-input-sm mono"
                    style={{ width: 250 }}
                    type="password"
                    value={sponsorPrivKey}
                    onChange={(e) => setSponsorPrivKey(e.target.value)}
                    disabled={previewMode}
                  />
                  <button
                    type="button"
                    className="ok-btn ok-btn-sm ok-btn-ghost"
                    onClick={() => setSponsorPrivKey(DEFAULT_SPONSOR_PRIVKEY)}
                    disabled={previewMode}
                  >
                    默认 #0
                  </button>
                </div>
              </div>
            </section>

            {wallet && (
              <section className="ok-settings-group">
                <div className="ok-setting-row">
                  <div className="ok-setting-label">
                    <strong>Master Seed (32 B)</strong>
                    <span className="mono">
                      {revealSeed
                        ? wallet.masterSeedHex
                        : "0x••••••••••••••••••••••••••••••••••••••••••••••••••••••••••••••••"}
                    </span>
                  </div>
                  <div className="ok-row-right">
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-ghost"
                      onClick={() => setRevealSeed((s) => !s)}
                    >
                      {revealSeed ? <EyeOff size={13} /> : <Eye size={13} />}
                      <span>{revealSeed ? "隐藏" : "显示"}</span>
                    </button>
                    <CopyButton value={wallet.masterSeedHex} label="复制" compact />
                  </div>
                </div>

                <div className="ok-setting-row">
                  <div className="ok-setting-label">
                    <strong>导入或重置 Master Seed</strong>
                    <span>覆盖本地种子不会同步异机已销毁的 WOTS 记录，请谨慎操作</span>
                  </div>
                  <div className="ok-row-right">
                    <input
                      className="ok-input ok-input-sm mono"
                      style={{ width: 220 }}
                      type="text"
                      placeholder="0x..."
                      value={seedInput}
                      onChange={(e) => setSeedInput(e.target.value)}
                      disabled={previewMode}
                    />
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-secondary"
                      onClick={handleImportSeed}
                      disabled={previewMode || !seedInput.trim() || !!busyAction}
                    >
                      导入
                    </button>
                    <button
                      type="button"
                      className="ok-btn ok-btn-sm ok-btn-danger"
                      onClick={handleResetWallet}
                      disabled={previewMode || !!busyAction}
                    >
                      重新生成
                    </button>
                  </div>
                </div>
              </section>
            )}
          </main>
        )}
      </div>

      {/* ==================== Focused Sheet 1: 收款 ==================== */}
      {activeSheet === "receive" && selectedVault && (
        <div
          className="ok-backdrop"
          onClick={() => setActiveSheet("none")}
          role="dialog"
          aria-modal="true"
          aria-label="收款地址"
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">收款 · 保险库 #{selectedVault.index}</h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => setActiveSheet("none")}
                aria-label="关闭"
              >
                <X size={16} />
              </button>
            </div>

            <div className="ok-qr-center">
              <QrCodeBox value={selectedVault.address} size={178} />
              <span className="ok-row-sub">
                仅接收 Nervos CKB ({selectedNetwork === "testnet" ? "Pudge Testnet" : "Devnet"}) ·
                一次性抗量子地址
              </span>
            </div>

            <div className="ok-addr-box">{selectedVault.address}</div>

            <div className="ok-row-right" style={{ justifyContent: "space-between" }}>
              <CopyButton value={selectedVault.address} label="复制收款地址" />
              {selectedNetwork === "testnet" && (
                <a
                  className="ok-link"
                  href="https://faucet.nervos.org/"
                  target="_blank"
                  rel="noreferrer"
                >
                  <span>Pudge 水龙头领币</span>
                  <ExternalLink size={12} />
                </a>
              )}
            </div>

            <div className="ok-faucet-bar">
              <div className="ok-label-row">
                <span>从 Sponsor 热钱包快捷转入</span>
                {sponsorInfo && (
                  <span className="num-tabular">
                    可用 {formatCkb(sponsorInfo.balanceShannons)} CKB
                  </span>
                )}
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <input
                  className="ok-input ok-input-sm num-tabular"
                  type="number"
                  min={61}
                  step={50}
                  value={fundAmount}
                  onChange={(e) => setFundAmount(e.target.value)}
                />
                <button
                  type="button"
                  className="ok-btn ok-btn-sm ok-btn-primary"
                  onClick={handleFundFromSponsor}
                  disabled={!!busyAction || (!client && !previewMode)}
                >
                  转入 {fundAmount} CKB
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 2: 发送 (2-Step) ==================== */}
      {activeSheet === "send" && selectedVault && (
        <div
          className="ok-backdrop"
          onClick={() => {
            setActiveSheet("none");
            setSendStep("form");
          }}
          role="dialog"
          aria-modal="true"
          aria-label="发送交易"
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">
                {sendStep === "form"
                  ? `发送 · 保险库 #${selectedVault.index}`
                  : "交易签名确认（SignGuard）"}
              </h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => {
                  setActiveSheet("none");
                  setSendStep("form");
                }}
                aria-label="关闭"
              >
                <X size={16} />
              </button>
            </div>

            {sendStep === "form" ? (
              <>
                <div className="ok-field">
                  <div className="ok-label-row">
                    <span>全部转出金额（一次性地址禁止拆分找零）</span>
                  </div>
                  <div className="ok-amount-box num-tabular">
                    <span className="ok-amount-val">
                      {formatCkb(selectedVault.chainStatus.balanceShannons)} CKB
                    </span>
                    <span className="ok-row-sub">全额 Sweep</span>
                  </div>
                </div>

                <div className="ok-field">
                  <div className="ok-label-row">
                    <span>收款地址</span>
                    <div className="ok-chip-row">
                      {sponsorInfo && (
                        <button
                          type="button"
                          className="ok-chip"
                          onClick={() => setDestAddress(sponsorInfo.address)}
                        >
                          填 Sponsor 地址
                        </button>
                      )}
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
                    <span>矿工费与签名模式</span>
                  </div>
                  <div className="ok-fee-grid">
                    <button
                      type="button"
                      className={`ok-fee-card ${sighashMode === "partial" ? "ok-fee-card-active" : ""}`}
                      onClick={() => setSighashMode("partial")}
                    >
                      <strong>Sponsor 代付（推荐）</strong>
                      <span>Partial 0x01 · 支持免重签加速</span>
                    </button>
                    <button
                      type="button"
                      className={`ok-fee-card ${sighashMode === "all" ? "ok-fee-card-active" : ""}`}
                      onClick={() => setSighashMode("all")}
                    >
                      <strong>从余额扣除</strong>
                      <span>RFC 446 0x00 · 标准全签</span>
                    </button>
                  </div>
                </div>

                {sighashMode === "partial" && (
                  <div className="ok-field">
                    <div className="ok-label-row">
                      <span>初始矿工费 (shannons)</span>
                    </div>
                    <div className="ok-chip-row">
                      {[
                        { v: "2000", label: "低 2,000 (可测加速)" },
                        { v: "50000", label: "标准 50,000" },
                        { v: "500000", label: "快 500,000" },
                      ].map((p) => (
                        <button
                          key={p.v}
                          type="button"
                          className={`ok-chip num-tabular ${partialInitFee === p.v ? "ok-chip-active" : ""}`}
                          onClick={() => setPartialInitFee(p.v)}
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                <button
                  type="button"
                  className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                  disabled={!!busyAction || !destAddress.trim() || (!client && !previewMode)}
                  onClick={() => void handlePrepareSendStep()}
                >
                  下一步
                </button>
              </>
            ) : (
              prepared && (
                <>
                  <div className="ok-receipt">
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">转出金额</span>
                      <span className="ok-receipt-v num-tabular">
                        <strong>{formatCkb(prepared.outputShannons)} CKB</strong>
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">收款方</span>
                      <span className="ok-receipt-v mono" title={destAddress}>
                        {truncateMiddle(destAddress, 14, 10)}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">矿工费</span>
                      <span className="ok-receipt-v num-tabular">
                        {prepared.sighashMode === "partial"
                          ? `Sponsor 代付 (${Number(partialInitFee || 0).toLocaleString()} shannons)`
                          : `${formatCkb(prepared.feeShannons)} CKB (Vault 扣除)`}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">签名格式</span>
                      <span className="ok-receipt-v num-tabular">
                        {selectedVariant === "wots-c" ? "v2 WOTS+C" : "v1 RFC 8391"} ·{" "}
                        {prepared.sighashMode === "partial" ? "Partial 0x01" : "All 0x00"}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">签名摘要</span>
                      <span className="ok-receipt-v mono" title={prepared.messageDigestHex}>
                        {truncateMiddle(prepared.messageDigestHex, 12, 10)}
                      </span>
                    </div>
                  </div>

                  <div className="ok-warn-strip">
                    签名并广播后，保险库 #{selectedVault.index} 私钥将永久失效，无法再次使用。
                  </div>

                  <HoldToSignButton
                    onConfirm={() => void handleConfirmSignAndSend()}
                    disabled={!!busyAction}
                  />

                  <button
                    type="button"
                    className="ok-btn ok-btn-rect ok-btn-ghost ok-btn-full"
                    disabled={!!busyAction}
                    onClick={() => setSendStep("form")}
                  >
                    返回修改
                  </button>
                </>
              )
            )}
          </div>
        </div>
      )}

      {/* ==================== Focused Sheet 3: 加速交易 ==================== */}
      {activeSheet === "speedup" && speedupTarget && (
        <div
          className="ok-backdrop"
          onClick={() => setActiveSheet("none")}
          role="dialog"
          aria-modal="true"
          aria-label="加速交易"
        >
          <div className="ok-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="ok-sheet-head">
              <h2 className="ok-sheet-title">加速交易（免重签 RBF）</h2>
              <button
                type="button"
                className="ok-icon-btn"
                onClick={() => setActiveSheet("none")}
                aria-label="关闭"
              >
                <X size={16} />
              </button>
            </div>

            <p className="muted" style={{ margin: 0 }}>
              直接复用已冻结的 {speedupTarget.witnessBytes} B WOTS 签名，仅更换 Sponsor
              手续费覆盖内存池中的旧交易，不触碰 WOTS 私钥。
            </p>

            <div className="ok-receipt">
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">当前交易</span>
                <span className="ok-receipt-v mono" title={speedupTarget.txHash}>
                  {truncateMiddle(speedupTarget.txHash, 12, 10)}
                </span>
              </div>
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">当前手续费</span>
                <span className="ok-receipt-v num-tabular">
                  {(speedupTarget.lastFeeShannons ?? 0).toLocaleString()} shannons
                </span>
              </div>
              <div className="ok-receipt-row">
                <span className="ok-receipt-k">已冻结签名</span>
                <span className="ok-receipt-v num-tabular">
                  {speedupTarget.witnessBytes} B (已加速 {speedupTarget.bumpCount} 次)
                </span>
              </div>
            </div>

            <div className="ok-field">
              <div className="ok-label-row">
                <span>选择新矿工费 (shannons)</span>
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
                  { val: "500000", label: "极速" },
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
            </div>

            <button
              type="button"
              className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
              disabled={!!busyAction || (!client && !previewMode)}
              onClick={() => void handleConfirmBumpFee()}
            >
              <Zap size={15} strokeWidth={2.1} />
              <span>确认免重签加速广播</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
