import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { ccc } from "@ckb-ccc/core";
import {
  ArrowRight,
  CheckCircle2,
  Coins,
  ExternalLink,
  Flame,
  Fuel,
  KeyRound,
  Lock,
  Plus,
  RefreshCw,
  Send,
  Settings,
  ShieldCheck,
  X,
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

export function App() {
  const previewMode = isBrowserPreview();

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

  const [fundedTab, setFundedTab] = useState<"sweep" | "receive">("sweep");
  const [destAddress, setDestAddress] = useState<string>("");
  const [fundAmount, setFundAmount] = useState<string>("150");
  const [sighashMode, setSighashMode] = useState<SighashMode>("partial");
  const [partialInitFee, setPartialInitFee] = useState<string>("2000");
  const [bumpFeeInput, setBumpFeeInput] = useState<string>("500000");

  const [prepared, setPrepared] = useState<PreparedSweepTx | null>(null);
  const [dualInspection, setDualInspection] = useState<DualChainInspection | null>(null);
  const [showInspector, setShowInspector] = useState<boolean>(true);
  const [showSettingsDrawer, setShowSettingsDrawer] = useState<boolean>(false);
  const [seedInput, setSeedInput] = useState<string>("");
  const [burnedTxStatus, setBurnedTxStatus] = useState<TxOnChainStatus>("unknown");

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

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

  // Load deployments once at startup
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

  // Sync browser preview store into active view when in dev browser preview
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

  // Reconnect client & reload variant snapshot whenever network / variant changes (real Tauri mode)
  useEffect(() => {
    if (previewMode || !activeDeployment) return;
    let cancelled = false;

    void (async () => {
      try {
        setBusyAction(
          `正在连接 ${activeDeployment.network.toUpperCase()} (${selectedVariant})...`,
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

  const portfolioStats = useMemo(() => {
    let totalShannons = 0n;
    let funded = 0;
    let unused = 0;
    let burned = 0;
    for (const v of vaultViews) {
      totalShannons += v.chainStatus.balanceShannons;
      if (v.chainStatus.lifecycle === "FUNDED") funded++;
      else if (v.chainStatus.lifecycle === "BURNED") burned++;
      else unused++;
    }
    return { totalShannons, funded, unused, burned };
  }, [vaultViews]);

  // Refresh burned tx status & inspection automatically when selecting a vault
  useEffect(() => {
    setPrepared(null);
    setFundedTab("sweep");
    const burn = selectedVault?.burnRecord;
    if (!burn) {
      setDualInspection(null);
      setBurnedTxStatus("unknown");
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
    previewMode,
    previewStore,
    selectedVariant,
    client,
    selectedVault?.index,
    selectedVault?.burnRecord?.txHash,
    selectedVault?.burnRecord?.messageDigestHex,
    selectedVault?.burnRecord?.sighashMode,
    selectedVault?.burnRecord?.lastFeeShannons,
    selectedVault?.burnRecord?.ctr,
  ]);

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

  const handleRefresh = async () => {
    if (previewMode) {
      setNotice({ kind: "ok", text: `Preview 状态已同步（Tip #${tipBlock}）` });
      return;
    }
    if (!activeDeployment || !client) return;
    try {
      setBusyAction("正在同步链上 Cell 状态...");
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
      setNotice({ kind: "ok", text: `已派生 Vault #${nextIdx} (${selectedVariant})` });
      return;
    }

    if (!activeDeployment || !client) return;
    try {
      setBusyAction("正在派生新的 One-Off Vault...");
      const snap = await invoke<WalletSnapshot>("create_next_vault", {
        variant: selectedVariant,
      });
      setWallet(snap);
      const newest = snap.vaults[snap.vaults.length - 1];
      setSelectedIndex(newest.index);
      await syncChain(snap, activeDeployment, client, sponsorPrivKey);
      setNotice({ kind: "ok", text: `已派生 Vault #${newest.index} (${selectedVariant})` });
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
        text: "该 Vault 已经销毁（BURNED），严禁再往已签过名的地址转入资金。",
      });
      return;
    }
    const amt = Number(fundAmount);
    if (!Number.isFinite(amt) || amt < 61) {
      setNotice({ kind: "err", text: "注资金额需 >= 61 CKB（Cell 最小占用容量）" });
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
      setNotice({ kind: "ok", text: `已在预览模式向 Vault #${selectedVault.index} 注资 ${amt} CKB` });
      return;
    }

    if (!client || !wallet) return;
    try {
      const timeoutMs = activeDeployment.network === "testnet" ? 180_000 : 30_000;
      setBusyAction(
        `正在从 Sponsor 向 Vault #${selectedVault.index} 转入 ${amt} CKB (${activeDeployment.network})...`,
      );
      const { txHash, status } = await fundVaultFromSponsor(
        client,
        sponsorPrivKey,
        selectedVault.address,
        amt,
        true,
        timeoutMs,
      );
      await syncChain(wallet, activeDeployment, client, sponsorPrivKey);
      setNotice({
        kind: "ok",
        text:
          status === "committed"
            ? `注资已上链确认：${txHash}`
            : `注资交易已广播（${status}）：${txHash}，请稍候点击刷新同步。`,
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePrepareSweep = async () => {
    if (!selectedVault || !activeDeployment) return;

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
      setShowInspector(true);
      setNotice({
        kind: "ok",
        text:
          sighashMode === "partial"
            ? "Partial Sighash (0x01) 交易已就绪：核对下方签署摘要并长按确认。"
            : "RFC 446 (0x00) 交易已就绪：核对下方签署摘要并长按确认。",
      });
      return;
    }

    if (!client) return;
    try {
      setBusyAction(
        sighashMode === "partial"
          ? "正在构造 Partial Sighash (0x01) 交易与双版哈希链透视..."
          : "正在构造 CKB_TX_MESSAGE_ALL (0x00) 交易与双版哈希链透视...",
      );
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
      setShowInspector(true);
      setNotice({
        kind: "ok",
        text:
          sighashMode === "partial"
            ? "Partial Sighash 摘要就绪：Vault 100% 转出，长按签名后支持免重签 Bump Fee。"
            : "RFC 446 摘要已就绪：可核对下方哈希链细节，确认后长按签名广播。",
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSignAndSweep = async () => {
    if (!selectedVault || !prepared || !activeDeployment) return;
    if (selectedVault.chainStatus.lifecycle === "BURNED") {
      setNotice({ kind: "err", text: "Vault 已销毁，拒绝再次签名。" });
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
      setNotice({
        kind: "ok",
        text: isPartial
          ? `已签署冻结 293 B 签名并广播 (pending)，可在下方演示免重签 Bump Fee。`
          : `已完成单次 Sweep 签名并上链确认 (committed)。`,
      });
      return;
    }

    if (!client) return;

    try {
      const initFee = BigInt(partialInitFee || "2000");
      if (prepared.sighashMode === "partial" && initFee < 1_000n) {
        setNotice({ kind: "err", text: "Partial 初始手续费至少需 1,000 shannons" });
        return;
      }

      setBusyAction(
        `正在用 Vault #${selectedVault.index} (${selectedVariant}) 单次签名并永久标记 Burned...`,
      );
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
        setBusyAction("正在挂载 Sponsor 手续费并广播 Partial Sighash 交易...");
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
        setPrepared(null);
        const st = await getTxStatus(client, res.txHash);
        setBurnedTxStatus(st);
        setNotice({
          kind: "ok",
          text: `Partial Sighash 已广播 (${st})：${res.txHash}（消耗 ${res.cycles?.toLocaleString() ?? "?"} cycles）。若未上链可随时点击 Bump Fee 免重签提费。`,
        });
      } else {
        setBusyAction(`正在估算 Cycles 并等待 ${activeDeployment.network} 确认...`);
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
        setPrepared(null);
        setBurnedTxStatus(status);
        setNotice({
          kind: "ok",
          text: `Sweep 已广播（${status}）：${txHash}（消耗 ${cycles?.toLocaleString() ?? "?"} cycles）`,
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

  const handleBumpFee = async (burn: BurnRecord, overrideFeeShannons?: bigint) => {
    const feeShannons = overrideFeeShannons ?? BigInt(bumpFeeInput || "0");
    const currentFee = BigInt(burn.lastFeeShannons ?? 0);
    if (feeShannons <= currentFee) {
      setNotice({
        kind: "err",
        text: `RBF 提费金额 (${feeShannons} shannons) 必须高于当前手续费 (${currentFee} shannons)`,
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
      setNotice({
        kind: "ok",
        text: `免重签 Bump Fee 成功 (${nextStatus})！复用同一份 293 B 冻结签名，手续费提升至 ${feeShannons.toLocaleString()} shannons。`,
      });
      return;
    }

    if (!client || !activeDeployment) return;
    if (!burn.witnessLockHex || !burn.partialOutputShannons || burn.partialInputs.length === 0) {
      setNotice({ kind: "err", text: "缺少已冻结的 Partial Sighash 载荷，无法 Bump Fee。" });
      return;
    }

    try {
      setBusyAction(
        `正在复用冻结的 ${burn.witnessBytes} B 签名更换 Sponsor 提费至 ${feeShannons.toLocaleString()} shannons...`,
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
      setNotice({
        kind: "ok",
        text: `免重签 Bump Fee 成功！新 Tx (${latestSt}): ${res.txHash}（cycles: ${res.cycles?.toLocaleString() ?? "?"}）`,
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
      setShowSettingsDrawer(false);
      setSeedInput("");
      await syncChain(snap, activeDeployment, client, sponsorPrivKey);
      setNotice({ kind: "ok", text: "已导入 Master Seed 并重建 Vault 派生视图" });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleResetWallet = async () => {
    if (previewMode || !activeDeployment || !client) return;
    try {
      setBusyAction("正在生成全新随机 Master Seed...");
      const snap = await invoke<WalletSnapshot>("reset_new_wallet", {
        variant: selectedVariant,
      });
      setWallet(snap);
      setSelectedIndex(0);
      setShowSettingsDrawer(false);
      await syncChain(snap, activeDeployment, client, sponsorPrivKey);
      setNotice({ kind: "ok", text: "已生成全新钱包种子" });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const explorerTxUrl = (txHash: string) => {
    if (!activeDeployment?.explorerTxBaseUrl) return null;
    return `${activeDeployment.explorerTxBaseUrl}${txHash}`;
  };

  const lifecycleStepIndex =
    selectedVault?.chainStatus.lifecycle === "BURNED"
      ? 2
      : selectedVault?.chainStatus.lifecycle === "FUNDED"
        ? 1
        : 0;

  return (
    <div className="app-shell">
      <aside className="rail">
        <div className="rail-brand">
          <div className="brand-mark" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none">
              <path
                d="M12 2.5L20 7V17L12 21.5L4 17V7L12 2.5Z"
                stroke="currentColor"
                strokeWidth="1.8"
              />
              <rect
                x="9"
                y="9"
                width="6"
                height="6"
                rx="1.2"
                fill="currentColor"
              />
            </svg>
          </div>
          <div>
            <div className="rail-title">WOTS Vault</div>
            <div className="rail-subtitle">Post-Quantum One-Off</div>
          </div>
        </div>

        <div className="rail-network">
          <div className="segmented segmented-full" aria-label="Network">
            {availableNetworks.map((net) => (
              <button
                key={net}
                type="button"
                className={`seg-btn ${selectedNetwork === net ? "seg-active" : ""}`}
                onClick={() => handleSelectNetwork(net)}
                disabled={!!busyAction}
              >
                {net === "testnet" ? "Pudge Testnet" : "Devnet"}
              </button>
            ))}
          </div>
        </div>

        <div className="portfolio-card">
          <div className="portfolio-label">当前锁合约合计活期</div>
          <div className="portfolio-val num-tabular">
            {formatCkb(portfolioStats.totalShannons)} <span>CKB</span>
          </div>
          <div className="portfolio-counts num-tabular">
            <span>{portfolioStats.funded} Funded</span>
            <span>·</span>
            <span>{portfolioStats.unused} Unused</span>
            <span>·</span>
            <span>{portfolioStats.burned} Burned</span>
          </div>
        </div>

        <div className="sidebar-header">
          <h2>One-Off Vaults</h2>
          <button
            className="btn btn-primary btn-xs"
            onClick={handleCreateVault}
            disabled={!!busyAction}
          >
            <Plus size={13} strokeWidth={2.3} />
            <span>新建</span>
          </button>
        </div>

        <div className="vault-list">
          {vaultViews.map((v) => (
            <button
              key={`${v.variant}-${v.index}`}
              className={`vault-item ${v.index === selectedVault?.index ? "vault-item-active" : ""}`}
              onClick={() => {
                setSelectedIndex(v.index);
                setNotice(null);
              }}
            >
              <div className="vault-item-top">
                <span className="vault-name">
                  <span
                    className={`dot-status dot-${v.chainStatus.lifecycle.toLowerCase()}`}
                    aria-hidden="true"
                  />
                  Vault #{v.index}
                  <span className="variant-badge">
                    {v.variant === "wots-c" ? "v2" : "v1"}
                  </span>
                </span>
                <span className={`state-tag state-${v.chainStatus.lifecycle.toLowerCase()}`}>
                  {v.chainStatus.lifecycle}
                </span>
              </div>
              <div className="vault-item-bottom">
                <span className="vault-balance num-tabular">
                  {formatCkb(v.chainStatus.balanceShannons)} CKB
                </span>
                <span className="vault-args-preview">{v.lockArgsHex.slice(0, 12)}...</span>
              </div>
            </button>
          ))}
        </div>

        <div className="rail-footer">
          {activeDeployment && (
            <div className="dep-card">
              <div className="dep-head">
                <span className="dep-title">
                  {activeDeployment.network.toUpperCase()} Type ID
                </span>
                {activeDeployment.explorerTxBaseUrl && (
                  <a
                    className="icon-ext-link"
                    href={`${activeDeployment.explorerTxBaseUrl}${activeDeployment.depTxHash}`}
                    target="_blank"
                    rel="noreferrer"
                    title="在 Pudge Explorer 查看合约部署"
                  >
                    <span>Explorer</span>
                    <ExternalLink size={11} />
                  </a>
                )}
              </div>
              <div className="dep-row">
                <span className="mono-xs" title={activeDeployment.codeHash}>
                  {activeDeployment.codeHash.slice(0, 14)}...{activeDeployment.codeHash.slice(-6)}
                </span>
                <CopyButton value={activeDeployment.codeHash} label="复制" compact />
              </div>
            </div>
          )}

          <button
            type="button"
            className={`btn btn-ghost btn-full ${showSettingsDrawer ? "btn-active" : ""}`}
            onClick={() => setShowSettingsDrawer((s) => !s)}
          >
            <Settings size={14} strokeWidth={1.9} />
            <span>Seed & Sponsor 设置</span>
          </button>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-left">
            <span className="crumb">
              {selectedNetwork === "testnet" ? "Pudge Testnet" : "Devnet"}
              {" / "}
              <strong>Vault #{selectedVault?.index ?? 0}</strong>
            </span>

            <div className="segmented" aria-label="Lock Variant">
              <button
                type="button"
                className={`seg-btn ${selectedVariant === "wots-c" ? "seg-active" : ""}`}
                onClick={() => {
                  setSelectedVariant("wots-c");
                  setNotice(null);
                }}
                disabled={!!busyAction || !availableVariantsForNetwork.has("wots-c")}
              >
                v2 WOTS+C (292 B)
              </button>
              <button
                type="button"
                className={`seg-btn ${selectedVariant === "wots-plus" ? "seg-active" : ""}`}
                onClick={() => {
                  setSelectedVariant("wots-plus");
                  setNotice(null);
                }}
                disabled={!!busyAction || !availableVariantsForNetwork.has("wots-plus")}
                title={
                  availableVariantsForNetwork.has("wots-plus")
                    ? "RFC 8391 WOTS+ (2,144 B)"
                    : "Pudge Testnet 仅部署 v2 wots-c-lock (Type ID)"
                }
              >
                v1 RFC 8391
              </button>
            </div>
          </div>

          <div className="topbar-right">
            {sponsorInfo && (
              <span className="sponsor-chip num-tabular">
                <Fuel size={13} strokeWidth={1.9} />
                <span>Sponsor: {formatCkb(sponsorInfo.balanceShannons)} CKB</span>
              </span>
            )}
            <div className="status-chip num-tabular">
              <span className={client || previewMode ? "led led-on" : "led led-off"} />
              <span>
                Block #{Number(tipBlock || 0).toLocaleString()}
                {previewMode ? " · 浏览器预览" : ""}
              </span>
            </div>
            <button
              className="icon-btn"
              onClick={handleRefresh}
              disabled={!!busyAction}
              title="刷新链上状态"
              aria-label="刷新链上状态"
            >
              <RefreshCw size={15} strokeWidth={2} />
            </button>
          </div>
        </header>

        {showSettingsDrawer && wallet && (
          <section className="settings-drawer">
            <div className="drawer-grid">
              <div className="drawer-col">
                <div className="drawer-head">
                  <h3>Master Seed 管理</h3>
                  <span className="muted-sm">所有 Vault 密钥均从此 32B 种子派生</span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">当前 Master Seed (32 B)</span>
                  <div className="kv-val mono-xs">
                    <span>{wallet.masterSeedHex}</span>
                    <CopyButton value={wallet.masterSeedHex} label="复制" compact />
                  </div>
                </div>
                <div className="inline-form">
                  <input
                    type="text"
                    placeholder="导入 32B Hex Seed (0x...)，注意无法恢复异机已烧毁记录"
                    value={seedInput}
                    onChange={(e) => setSeedInput(e.target.value)}
                    disabled={previewMode}
                  />
                  <button
                    className="btn btn-primary btn-sm"
                    onClick={handleImportSeed}
                    disabled={previewMode || !seedInput.trim() || !!busyAction}
                  >
                    导入
                  </button>
                  <button
                    className="btn btn-danger btn-sm"
                    onClick={handleResetWallet}
                    disabled={previewMode || !!busyAction}
                  >
                    生成新 Seed
                  </button>
                </div>
              </div>

              <div className="drawer-col">
                <div className="drawer-head">
                  <h3>Sponsor 手续费热钱包（{selectedNetwork.toUpperCase()}）</h3>
                  <span className="muted-sm num-tabular">
                    {sponsorInfo
                      ? `可用 ${formatCkb(sponsorInfo.balanceShannons)} CKB`
                      : "查询中"}
                  </span>
                </div>
                <div className="kv-row">
                  <span className="kv-key">Sponsor 地址</span>
                  <div className="kv-val mono-xs">
                    <span>{sponsorInfo?.address ?? "-"}</span>
                    {sponsorInfo && (
                      <CopyButton value={sponsorInfo.address} label="复制" compact />
                    )}
                  </div>
                </div>
                <div className="inline-form">
                  <input
                    type="password"
                    placeholder="Sponsor Secp256k1 私钥 (0x...)"
                    value={sponsorPrivKey}
                    onChange={(e) => setSponsorPrivKey(e.target.value)}
                    disabled={previewMode}
                  />
                  <button
                    className="btn btn-ghost btn-sm"
                    onClick={() => setSponsorPrivKey(DEFAULT_SPONSOR_PRIVKEY)}
                    disabled={previewMode}
                  >
                    重置为 offckb #0
                  </button>
                </div>
              </div>
            </div>
          </section>
        )}

        {notice && (
          <div className={`banner ${notice.kind === "err" ? "banner-err" : "banner-ok"}`}>
            <span>{notice.text}</span>
            <button
              className="banner-close"
              onClick={() => setNotice(null)}
              aria-label="关闭提示"
            >
              <X size={15} />
            </button>
          </div>
        )}

        {busyAction && <div className="busy-bar">{busyAction}</div>}

        <main className="workbench">
          {selectedVault ? (
            <>
              {/* Hero Header & 3-Step Lifecycle */}
              <section className="panel hero-panel">
                <div className="hero-top">
                  <div>
                    <div className="title-row">
                      <h1>Vault #{selectedVault.index}</h1>
                      <span className="variant-tag">
                        {selectedVault.variant === "wots-c"
                          ? "v2 WOTS+C · 292 B"
                          : "v1 RFC 8391 · 2,144 B"}
                      </span>
                      <span
                        className={`state-tag state-${selectedVault.chainStatus.lifecycle.toLowerCase()}`}
                      >
                        {selectedVault.chainStatus.lifecycle}
                      </span>
                    </div>
                    <p className="muted">
                      {selectedVault.chainStatus.lifecycle === "UNUSED" &&
                        "全新一次性量子保险库：可安全转入任意 CKB，未来仅能执行一次 Sweep 签发。"}
                      {selectedVault.chainStatus.lifecycle === "FUNDED" &&
                        `链上持有 ${selectedVault.chainStatus.liveCellCount} 个 Live Cell，可随时一次性扫空至目标地址。`}
                      {selectedVault.chainStatus.lifecycle === "BURNED" &&
                        "已签署并永久销毁：一次性私钥已在本地硬件级状态机熔断，绝不会二次签名。"}
                    </p>
                  </div>

                  <div className="hero-balance-wrap">
                    <div className="hero-balance num-tabular">
                      {formatCkb(selectedVault.chainStatus.balanceShannons)}
                      <span> CKB</span>
                    </div>
                    <div className="hero-sub num-tabular">
                      {selectedVault.chainStatus.liveCellCount === 1
                        ? "1 Live Cell"
                        : `${selectedVault.chainStatus.liveCellCount} Live Cells`}
                    </div>
                  </div>
                </div>

                <div className="lifecycle-bar" aria-label="Vault Lifecycle">
                  <div
                    className={`life-step ${lifecycleStepIndex === 0 ? "life-active" : "life-passed"}`}
                  >
                    <KeyRound size={14} strokeWidth={2} />
                    <span>1. Unused 派生地址</span>
                  </div>
                  <ArrowRight size={14} className="life-arrow" />
                  <div
                    className={`life-step ${lifecycleStepIndex === 1 ? "life-active" : lifecycleStepIndex > 1 ? "life-passed" : ""}`}
                  >
                    <Coins size={14} strokeWidth={2} />
                    <span>2. Funded 待扫空</span>
                  </div>
                  <ArrowRight size={14} className="life-arrow" />
                  <div className={`life-step ${lifecycleStepIndex === 2 ? "life-burned" : ""}`}>
                    <Flame size={14} strokeWidth={2} />
                    <span>3. Burned 用完即焚</span>
                  </div>
                </div>
              </section>

              {/* UNUSED: Deposit Studio */}
              {selectedVault.chainStatus.lifecycle === "UNUSED" && (
                <section className="panel">
                  <div className="panel-head-inline">
                    <h3>接收资金与快捷注资（Deposit Studio）</h3>
                    {activeDeployment?.network === "testnet" && (
                      <a
                        className="icon-ext-link"
                        href="https://faucet.nervos.org/"
                        target="_blank"
                        rel="noreferrer"
                      >
                        <span>前往 Pudge Faucet 领测试币</span>
                        <ExternalLink size={12} />
                      </a>
                    )}
                  </div>

                  <div className="receive-grid">
                    <div className="qr-col">
                      <QrCodeBox value={selectedVault.address} size={154} />
                      <span className="muted-sm">扫码向本一次性地址转账</span>
                    </div>

                    <div className="receive-details">
                      <div className="kv-row">
                        <span className="kv-key">
                          Vault 收款地址 ({activeDeployment?.network.toUpperCase()})
                        </span>
                        <div className="kv-val mono-sm">
                          <span>{selectedVault.address}</span>
                          <CopyButton value={selectedVault.address} label="复制地址" />
                        </div>
                      </div>

                      <div className="kv-row">
                        <span className="kv-key">
                          lock.args (32 B{" "}
                          {selectedVault.variant === "wots-c"
                            ? "= pk_seed[16] || pk_root[16]"
                            : "= SHA256(pk_root || pub_seed)"}
                          )
                        </span>
                        <div className="kv-val mono-xs">
                          <span>{selectedVault.lockArgsHex}</span>
                          <CopyButton value={selectedVault.lockArgsHex} label="复制" compact />
                        </div>
                      </div>

                      <div className="fund-bar">
                        <span className="kv-key">从 Sponsor 热钱包快捷转入测试币</span>
                        <div className="inline-form">
                          <input
                            type="number"
                            min={61}
                            step={50}
                            value={fundAmount}
                            onChange={(e) => setFundAmount(e.target.value)}
                          />
                          <span className="unit-label">CKB</span>
                          <button
                            className="btn btn-secondary"
                            onClick={handleFundFromSponsor}
                            disabled={!!busyAction || (!client && !previewMode)}
                          >
                            转入 {fundAmount} CKB 到 Vault #{selectedVault.index}
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                </section>
              )}

              {/* FUNDED: Clean Sweep / Deposit Switch */}
              {selectedVault.chainStatus.lifecycle === "FUNDED" && (
                <section className="panel">
                  <div className="panel-head-inline">
                    <h3>操作工作台（Vault #{selectedVault.index}）</h3>
                    <div className="segmented" aria-label="Vault Actions">
                      <button
                        type="button"
                        className={`seg-btn ${fundedTab === "sweep" ? "seg-active" : ""}`}
                        onClick={() => setFundedTab("sweep")}
                      >
                        发起 Sweep 扫空
                      </button>
                      <button
                        type="button"
                        className={`seg-btn ${fundedTab === "receive" ? "seg-active" : ""}`}
                        onClick={() => setFundedTab("receive")}
                      >
                        收款地址 & 追加注资
                      </button>
                    </div>
                  </div>

                  {fundedTab === "receive" ? (
                    <div className="receive-grid">
                      <div className="qr-col">
                        <QrCodeBox value={selectedVault.address} size={146} />
                        <span className="muted-sm">支持多 Cell 合并扫空</span>
                      </div>
                      <div className="receive-details">
                        <div className="kv-row">
                          <span className="kv-key">Vault 收款地址</span>
                          <div className="kv-val mono-sm">
                            <span>{selectedVault.address}</span>
                            <CopyButton value={selectedVault.address} label="复制地址" />
                          </div>
                        </div>
                        <div className="fund-bar">
                          <span className="kv-key">追加转入（将作为同 Script Group 多输入一并花费）</span>
                          <div className="inline-form">
                            <input
                              type="number"
                              min={61}
                              step={50}
                              value={fundAmount}
                              onChange={(e) => setFundAmount(e.target.value)}
                            />
                            <span className="unit-label">CKB</span>
                            <button
                              className="btn btn-secondary"
                              onClick={handleFundFromSponsor}
                              disabled={!!busyAction || (!client && !previewMode)}
                            >
                              追加转入 {fundAmount} CKB
                            </button>
                          </div>
                        </div>
                      </div>
                    </div>
                  ) : (
                    <>
                      <div className="mode-tiles" role="radiogroup" aria-label="Sighash Mode">
                        <button
                          type="button"
                          role="radio"
                          aria-checked={sighashMode === "partial"}
                          className={`mode-tile ${sighashMode === "partial" ? "mode-tile-active" : ""}`}
                          onClick={() => {
                            setSighashMode("partial");
                            setPrepared(null);
                          }}
                        >
                          <div className="mode-tile-top">
                            <span className="mode-title">Partial Sighash (0x01)</span>
                            <span className="pill pill-accent">推荐 · 免重签提费</span>
                          </div>
                          <p className="mode-desc">
                            仅锁定 Vault 输入与 Output[0] 全额转账，手续费由外部 Sponsor 支付；拥堵时可无限次 Bump Fee。
                          </p>
                        </button>

                        <button
                          type="button"
                          role="radio"
                          aria-checked={sighashMode === "all"}
                          className={`mode-tile ${sighashMode === "all" ? "mode-tile-active" : ""}`}
                          onClick={() => {
                            setSighashMode("all");
                            setPrepared(null);
                          }}
                        >
                          <div className="mode-tile-top">
                            <span className="mode-title">Full TX All (0x00)</span>
                            <span className="pill">RFC 446 标准</span>
                          </div>
                          <p className="mode-desc">
                            从 Vault 余额自身扣除手续费并承诺整笔交易，不依赖外部 Sponsor，适合网络宽松时极简自签扫空。
                          </p>
                        </button>
                      </div>

                      <div className="field-group">
                        <label>目标收款地址</label>
                        <div className="inline-form">
                          <input
                            type="text"
                            value={destAddress}
                            onChange={(e) => {
                              setDestAddress(e.target.value);
                              setPrepared(null);
                            }}
                            placeholder="ckt1..."
                          />
                          {sponsorInfo && (
                            <button
                              className="btn btn-ghost btn-sm"
                              onClick={() => {
                                setDestAddress(sponsorInfo.address);
                                setPrepared(null);
                              }}
                            >
                              填 Sponsor 地址
                            </button>
                          )}
                          {activeDeployment?.network === "devnet" && (
                            <button
                              className="btn btn-ghost btn-sm"
                              onClick={() => {
                                setDestAddress(DEVNET_ACCOUNT_1_ADDRESS);
                                setPrepared(null);
                              }}
                            >
                              填 Devnet #1
                            </button>
                          )}
                        </div>
                      </div>

                      {sighashMode === "partial" && (
                        <div className="field-group">
                          <label>初始 Sponsor 手续费（shannons · 设为 2,000 可演示 Mempool 卡单提费）</label>
                          <div className="inline-form">
                            <input
                              type="number"
                              min={1000}
                              step={1000}
                              value={partialInitFee}
                              onChange={(e) => setPartialInitFee(e.target.value)}
                            />
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setPartialInitFee("2000")}
                            >
                              2,000 (低费测 RBF)
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setPartialInitFee("50000")}
                            >
                              50,000 (常规)
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              onClick={() => setPartialInitFee("500000")}
                            >
                              500,000 (加急)
                            </button>
                          </div>
                        </div>
                      )}

                      {!prepared ? (
                        <button
                          className="btn btn-primary"
                          onClick={handlePrepareSweep}
                          disabled={!!busyAction || !destAddress.trim() || (!client && !previewMode)}
                        >
                          <Send size={14} strokeWidth={2} />
                          <span>预构造交易 & 预览双版哈希链</span>
                        </button>
                      ) : (
                        <div className="review-sheet">
                          <div className="review-header">
                            <span className="review-title">
                              <ShieldCheck size={15} strokeWidth={2} />
                              <span>待签交易核对清单（Anti-Blind-Signing Review）</span>
                            </span>
                            <button
                              className="btn-link"
                              onClick={() => setPrepared(null)}
                              disabled={!!busyAction}
                            >
                              重新修改参数
                            </button>
                          </div>

                          <div className="review-rows">
                            <div className="review-row">
                              <span className="review-k">转出 Vault</span>
                              <span className="review-v mono-xs">
                                Vault #{selectedVault.index} ({selectedVault.liveCells.length || 1} Cell)
                              </span>
                            </div>
                            <div className="review-row">
                              <span className="review-k">收款地址 (Output[0])</span>
                              <span className="review-v mono-xs">{destAddress}</span>
                            </div>
                            <div className="review-row">
                              <span className="review-k">到账金额</span>
                              <span className="review-v num-tabular">
                                <strong>{formatCkb(prepared.outputShannons)} CKB</strong>
                              </span>
                            </div>
                            <div className="review-row">
                              <span className="review-k">手续费承担</span>
                              <span className="review-v num-tabular">
                                {prepared.sighashMode === "partial"
                                  ? `外部 Sponsor 支付 ${Number(partialInitFee || 0).toLocaleString()} shannons（Vault 0 扣费）`
                                  : `Vault 扣除 ${formatCkb(prepared.feeShannons)} CKB`}
                              </span>
                            </div>
                            <div className="review-row">
                              <span className="review-k">
                                签名摘要 (
                                {prepared.sighashMode === "partial"
                                  ? "Partial 0x01"
                                  : "TX_ALL 0x00"}
                                )
                              </span>
                              <span className="review-v mono-xs">{prepared.messageDigestHex}</span>
                            </div>
                          </div>

                          <div className="review-actions">
                            <HoldToSignButton
                              onConfirm={() => void handleSignAndSweep()}
                              disabled={!!busyAction}
                            />
                            <button
                              type="button"
                              className="btn btn-ghost"
                              onClick={() => setPrepared(null)}
                              disabled={!!busyAction}
                            >
                              取消
                            </button>
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </section>
              )}

              {/* BURNED: Receipt & Partial Sighash Bump Fee */}
              {selectedVault.chainStatus.lifecycle === "BURNED" && (
                <section className="panel panel-burned">
                  <div className="panel-head-inline">
                    <h3>已销毁回执（Burned Receipt）</h3>
                    {selectedVault.burnRecord && (
                      <div className="kv-actions">
                        <span className={`tx-status tx-${burnedTxStatus}`}>
                          {burnedTxStatus === "committed" && (
                            <CheckCircle2 size={12} strokeWidth={2.2} />
                          )}
                          <span>链上状态：{burnedTxStatus}</span>
                        </span>
                        <button
                          className="btn btn-ghost btn-xs"
                          onClick={() => {
                            if (previewMode) {
                              setNotice({ kind: "ok", text: `Preview 交易状态：${burnedTxStatus}` });
                              return;
                            }
                            if (client && selectedVault.burnRecord) {
                              void getTxStatus(client, selectedVault.burnRecord.txHash).then(
                                setBurnedTxStatus,
                              );
                            }
                          }}
                        >
                          查状态
                        </button>
                      </div>
                    )}
                  </div>

                  {selectedVault.burnRecord ? (
                    <>
                      <div className="telemetry-strip num-tabular">
                        <div className="metric-box">
                          <span className="metric-label">CKB-VM 实测消耗</span>
                          <span className="metric-value">
                            {selectedVault.burnRecord.cycles != null
                              ? `${selectedVault.burnRecord.cycles.toLocaleString()} cycles`
                              : "未记录"}
                          </span>
                        </div>
                        <div className="metric-box">
                          <span className="metric-label">Witness 尺寸</span>
                          <span className="metric-value">
                            {selectedVault.burnRecord.witnessBytes} B (
                            {selectedVault.burnRecord.sighashMode === "partial" ? "Partial 0x01" : "All 0x00"}
                            )
                          </span>
                        </div>
                        <div className="metric-box">
                          <span className="metric-label">Grinding 计数器</span>
                          <span className="metric-value">
                            {selectedVault.burnRecord.ctr != null
                              ? `ctr = ${selectedVault.burnRecord.ctr}`
                              : "RFC 8391 (Checksum)"}
                          </span>
                        </div>
                        <div className="metric-box">
                          <span className="metric-label">手续费 · Bump {selectedVault.burnRecord.bumpCount} 次</span>
                          <span className="metric-value">
                            {selectedVault.burnRecord.lastFeeShannons != null
                              ? `${selectedVault.burnRecord.lastFeeShannons.toLocaleString()} shannons`
                              : "-"}
                          </span>
                        </div>
                      </div>

                      <div className="kv-list">
                        <div className="kv-row">
                          <span className="kv-key">最新广播 Tx Hash</span>
                          <div className="kv-val mono-sm">
                            <span>{selectedVault.burnRecord.txHash}</span>
                            <div className="kv-actions">
                              <CopyButton
                                value={selectedVault.burnRecord.txHash}
                                label="复制"
                                compact
                              />
                              {explorerTxUrl(selectedVault.burnRecord.txHash) && (
                                <a
                                  className="icon-ext-link"
                                  href={explorerTxUrl(selectedVault.burnRecord.txHash) ?? "#"}
                                  target="_blank"
                                  rel="noreferrer"
                                >
                                  <span>Explorer</span>
                                  <ExternalLink size={11} />
                                </a>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="kv-row">
                          <span className="kv-key">收款地址</span>
                          <div className="kv-val mono-xs">
                            <span>{selectedVault.burnRecord.destination}</span>
                            <CopyButton
                              value={selectedVault.burnRecord.destination}
                              label="复制"
                              compact
                            />
                          </div>
                        </div>
                      </div>

                      {selectedVault.burnRecord.sighashMode === "partial" &&
                        selectedVault.burnRecord.witnessLockHex &&
                        selectedVault.burnRecord.partialInputs.length > 0 &&
                        selectedVault.burnRecord.partialOutputShannons && (
                          <div className="bump-box">
                            <div className="bump-schematic">
                              <div className="schematic-part schematic-frozen">
                                <Lock size={13} strokeWidth={2} />
                                <span>
                                  已冻结 {selectedVault.burnRecord.witnessBytes} B WOTS Witness (永不重签)
                                </span>
                              </div>
                              <span className="schematic-plus">+</span>
                              <div className="schematic-part schematic-swappable">
                                <RefreshCw size={13} strokeWidth={2} />
                                <span>可无限替换 Sponsor 手续费 Cell (RBF)</span>
                              </div>
                            </div>

                            {burnedTxStatus === "committed" ? (
                              <div className="committed-note">
                                <CheckCircle2 size={15} strokeWidth={2} />
                                <span>
                                  该交易已在链上最终确认（committed），Vault Cell 已消费清零。
                                </span>
                              </div>
                            ) : (
                              <div className="inline-form">
                                <input
                                  type="number"
                                  min={1000}
                                  step={10000}
                                  value={bumpFeeInput}
                                  onChange={(e) => setBumpFeeInput(e.target.value)}
                                />
                                <span className="unit-label">shannons</span>
                                <button
                                  className="btn btn-ghost btn-sm"
                                  disabled={!!busyAction}
                                  onClick={() => {
                                    const next = BigInt(
                                      Math.max(
                                        (selectedVault.burnRecord?.lastFeeShannons ?? 2000) * 2,
                                        10_000,
                                      ),
                                    );
                                    setBumpFeeInput(next.toString());
                                    void handleBumpFee(selectedVault.burnRecord!, next);
                                  }}
                                >
                                  2× 提费
                                </button>
                                <button
                                  className="btn btn-ghost btn-sm"
                                  disabled={!!busyAction}
                                  onClick={() => {
                                    const next = BigInt(
                                      Math.max(
                                        (selectedVault.burnRecord?.lastFeeShannons ?? 2000) * 10,
                                        50_000,
                                      ),
                                    );
                                    setBumpFeeInput(next.toString());
                                    void handleBumpFee(selectedVault.burnRecord!, next);
                                  }}
                                >
                                  10× 提费
                                </button>
                                <button
                                  className="btn btn-primary"
                                  disabled={!!busyAction || (!client && !previewMode)}
                                  onClick={() =>
                                    void handleBumpFee(selectedVault.burnRecord!)
                                  }
                                >
                                  Bump Fee 重发（免重签）
                                </button>
                              </div>
                            )}
                          </div>
                        )}
                    </>
                  ) : (
                    <p className="muted">
                      链上历史交易已花费该 Vault（历史 Tx:{" "}
                      {selectedVault.chainStatus.historyTxHashes.join(", ") || "未知"}）。
                    </p>
                  )}
                </section>
              )}

              {dualInspection && (
                <section className="panel">
                  <div className="panel-head-inline">
                    <span className="mono-xs">摘要：{dualInspection.v2.messageDigestHex}</span>
                    <button
                      className="btn-link"
                      onClick={() => setShowInspector((s) => !s)}
                    >
                      {showInspector ? "收起原理透视" : "展开原理透视"}
                    </button>
                  </div>
                  {showInspector && (
                    <ChainInspector
                      dual={dualInspection}
                      activeVariant={selectedVault.variant}
                      sighashMode={
                        prepared?.sighashMode ?? selectedVault.burnRecord?.sighashMode
                      }
                      actualCycles={selectedVault.burnRecord?.cycles}
                    />
                  )}
                </section>
              )}
            </>
          ) : (
            <div className="panel">正在初始化 Vault 工作台...</div>
          )}
        </main>
      </div>
    </div>
  );
}
