import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { ccc } from "@ckb-ccc/core";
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
  const [deployments, setDeployments] = useState<DeploymentConfig[]>([]);
  const [selectedNetwork, setSelectedNetwork] = useState<string>("testnet");
  const [selectedVariant, setSelectedVariant] = useState<VaultVariant>("wots-c");

  const [client, setClient] = useState<ccc.ClientPublicTestnet | null>(null);
  const [tipBlock, setTipBlock] = useState<string>("-");
  const [wallet, setWallet] = useState<WalletSnapshot | null>(null);
  const [vaultViews, setVaultViews] = useState<VaultView[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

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
  }, []);

  // Reconnect client & reload variant snapshot whenever network / variant changes
  useEffect(() => {
    if (!activeDeployment) return;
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
  }, [activeDeployment, selectedVariant, sponsorPrivKey, syncChain]);

  const selectedVault = useMemo(
    () => vaultViews.find((v) => v.index === selectedIndex) ?? vaultViews[0] ?? null,
    [vaultViews, selectedIndex],
  );

  // Refresh burned tx status & inspection automatically when selecting a burned vault
  useEffect(() => {
    setPrepared(null);
    const burn = selectedVault?.burnRecord;
    if (!burn) {
      setDualInspection(null);
      setBurnedTxStatus("unknown");
      return;
    }

    if (burn.lastFeeShannons) {
      setBumpFeeInput(String(Math.max(burn.lastFeeShannons * 5, 50_000)));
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
    client,
    selectedVault?.index,
    selectedVault?.burnRecord?.txHash,
    selectedVault?.burnRecord?.messageDigestHex,
    selectedVault?.burnRecord?.sighashMode,
    selectedVault?.burnRecord?.lastFeeShannons,
  ]);

  const handleSelectNetwork = (net: string) => {
    setSelectedNetwork(net);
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
    if (!selectedVault || !client || !wallet || !activeDeployment) return;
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
    if (!selectedVault || !client || !activeDeployment) return;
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
            ? "Partial Sighash 摘要就绪：Vault 100% 转出且由 Sponsor 付手续费，单次签名后支持免重签 Bump Fee。"
            : "RFC 446 摘要已就绪：可展开下方原理透视检查链步数，确认后单次签名广播。",
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSignAndSweep = async () => {
    if (!selectedVault || !prepared || !client || !activeDeployment) return;
    if (selectedVault.chainStatus.lifecycle === "BURNED") {
      setNotice({ kind: "err", text: "Vault 已销毁，拒绝再次签名。" });
      return;
    }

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
          text: `Partial Sighash 已广播 (${st})：${res.txHash}（消耗 ${res.cycles?.toLocaleString() ?? "?"} cycles）。若未上链可随时点击 Bump Fee 免重签提费！`,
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
    if (!client || !activeDeployment) return;
    if (!burn.witnessLockHex || !burn.partialOutputShannons || burn.partialInputs.length === 0) {
      setNotice({ kind: "err", text: "缺少已冻结的 Partial Sighash 载荷，无法 Bump Fee。" });
      return;
    }

    try {
      const feeShannons = overrideFeeShannons ?? BigInt(bumpFeeInput || "0");
      const currentFee = BigInt(burn.lastFeeShannons ?? 0);
      if (feeShannons <= currentFee) {
        setNotice({
          kind: "err",
          text: `RBF 提费金额 (${feeShannons} shannons) 必须高于当前手续费 (${currentFee} shannons)`,
        });
        return;
      }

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

      // Brief poll for RBF confirmation or pending state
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
    if (!activeDeployment || !client) return;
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
    if (!activeDeployment || !client) return;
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

  const copyText = (value: string, label: string) => {
    void navigator.clipboard.writeText(value);
    setNotice({ kind: "ok", text: `已复制 ${label}` });
  };

  const explorerTxUrl = (txHash: string) => {
    if (!activeDeployment?.explorerTxBaseUrl) return null;
    return `${activeDeployment.explorerTxBaseUrl}${txHash}`;
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-badge">PQ</span>
          <div>
            <h1>WOTS One-Off Vault</h1>
            <p className="muted-sm">
              Nervos CKB 抗量子一次性冷保险库 · Partial Sighash (免重签提费)
            </p>
          </div>
        </div>

        <div className="topbar-controls">
          <div className="segmented" aria-label="Network">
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

          <div className="segmented" aria-label="Lock Variant">
            <button
              type="button"
              className={`seg-btn ${selectedVariant === "wots-c" ? "seg-active" : ""}`}
              onClick={() => setSelectedVariant("wots-c")}
              disabled={!!busyAction || !availableVariantsForNetwork.has("wots-c")}
            >
              v2 WOTS+C (292 B)
            </button>
            <button
              type="button"
              className={`seg-btn ${selectedVariant === "wots-plus" ? "seg-active" : ""}`}
              onClick={() => setSelectedVariant("wots-plus")}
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

          <div className="status-chip num-tabular">
            <span className={client ? "led led-on" : "led led-off"} />
            <span>
              {activeDeployment
                ? `${activeDeployment.network.toUpperCase()} · #${tipBlock}`
                : "未连接"}
            </span>
          </div>

          <button className="btn btn-ghost" onClick={handleRefresh} disabled={!!busyAction}>
            刷新
          </button>
          <button
            className={`btn btn-ghost ${showSettingsDrawer ? "btn-active" : ""}`}
            onClick={() => setShowSettingsDrawer((s) => !s)}
          >
            Seed & Sponsor
          </button>
        </div>
      </header>

      {showSettingsDrawer && wallet && (
        <section className="settings-drawer">
          <div className="drawer-grid">
            <div className="drawer-col">
              <div className="drawer-head">
                <h3>Master Seed 管理</h3>
                <span className="muted-sm">所有 Vault 私钥由此 32B 种子派生</span>
              </div>
              <div className="kv-row">
                <span className="kv-key">当前 Seed (32 B)</span>
                <div className="kv-val mono-xs">
                  <span>{wallet.masterSeedHex}</span>
                  <button
                    className="btn-link"
                    onClick={() => copyText(wallet.masterSeedHex, "Master Seed")}
                  >
                    复制
                  </button>
                </div>
              </div>
              <div className="inline-form">
                <input
                  type="text"
                  placeholder="导入 32B Hex Seed (0x...)，注意无法恢复异机已烧毁记录"
                  value={seedInput}
                  onChange={(e) => setSeedInput(e.target.value)}
                />
                <button
                  className="btn btn-primary btn-sm"
                  onClick={handleImportSeed}
                  disabled={!seedInput.trim() || !!busyAction}
                >
                  导入
                </button>
                <button
                  className="btn btn-danger btn-sm"
                  onClick={handleResetWallet}
                  disabled={!!busyAction}
                >
                  生成新 Seed
                </button>
              </div>
            </div>

            <div className="drawer-col">
              <div className="drawer-head">
                <h3>Sponsor 手续费热钱包（{selectedNetwork.toUpperCase()}）</h3>
                <span className="muted-sm">
                  {sponsorInfo
                    ? `余额 ${formatCkb(sponsorInfo.balanceShannons)} CKB`
                    : "余额查询中"}
                </span>
              </div>
              <div className="kv-row">
                <span className="kv-key">Sponsor 地址</span>
                <div className="kv-val mono-xs">
                  <span>{sponsorInfo?.address ?? "-"}</span>
                  {sponsorInfo && (
                    <button
                      className="btn-link"
                      onClick={() => copyText(sponsorInfo.address, "Sponsor 地址")}
                    >
                      复制
                    </button>
                  )}
                </div>
              </div>
              <div className="inline-form">
                <input
                  type="password"
                  placeholder="Sponsor Secp256k1 私钥 (0x...)"
                  value={sponsorPrivKey}
                  onChange={(e) => setSponsorPrivKey(e.target.value)}
                />
                <button
                  className="btn btn-ghost btn-sm"
                  onClick={() => setSponsorPrivKey(DEFAULT_SPONSOR_PRIVKEY)}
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
          <button className="banner-close" onClick={() => setNotice(null)}>
            ×
          </button>
        </div>
      )}

      {busyAction && <div className="busy-bar">{busyAction}</div>}

      <div className="main-layout">
        <aside className="sidebar">
          <div className="sidebar-header">
            <h2>One-Off Vaults</h2>
            <button
              className="btn btn-primary btn-sm"
              onClick={handleCreateVault}
              disabled={!!busyAction}
            >
              + 新建 Vault
            </button>
          </div>

          <div className="vault-list">
            {vaultViews.map((v) => (
              <button
                key={`${v.variant}-${v.index}`}
                className={`vault-item ${v.index === selectedVault?.index ? "vault-item-active" : ""}`}
                onClick={() => setSelectedIndex(v.index)}
              >
                <div className="vault-item-top">
                  <span className="vault-name">
                    Vault #{v.index}
                    <span className="variant-badge">
                      {v.variant === "wots-c" ? "v2" : "v1"}
                    </span>
                  </span>
                  <span className={`state-tag state-${v.chainStatus.lifecycle.toLowerCase()}`}>
                    {v.chainStatus.lifecycle}
                  </span>
                </div>
                <div className="vault-balance num-tabular">
                  {formatCkb(v.chainStatus.balanceShannons)} CKB
                </div>
                <div className="vault-args-preview">{v.lockArgsHex.slice(0, 20)}...</div>
              </button>
            ))}
          </div>

          {activeDeployment && (
            <div className="dep-card">
              <div className="dep-title">
                合约部署 ({activeDeployment.network.toUpperCase()} Type ID)
              </div>
              <div className="mono-xs" title={activeDeployment.codeHash}>
                code: {activeDeployment.codeHash.slice(0, 14)}...
                {activeDeployment.codeHash.slice(-8)}
              </div>
              <div className="mono-xs" title={activeDeployment.depTxHash}>
                dep_tx: {activeDeployment.depTxHash.slice(0, 14)}...
                {activeDeployment.depTxHash.slice(-8)}
              </div>
              {activeDeployment.explorerTxBaseUrl && (
                <a
                  className="explorer-link"
                  href={`${activeDeployment.explorerTxBaseUrl}${activeDeployment.depTxHash}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  在 Pudge Explorer 查看部署交易 ↗
                </a>
              )}
            </div>
          )}
        </aside>

        <main className="content">
          {selectedVault ? (
            <>
              <section className="panel">
                <div className="panel-head">
                  <div>
                    <div className="title-row">
                      <h2>
                        Vault #{selectedVault.index}
                        <span className="variant-tag">
                          {selectedVault.variant === "wots-c"
                            ? "v2 WOTS+C (292 B)"
                            : "v1 RFC 8391 (2,144 B)"}
                        </span>
                      </h2>
                      <span
                        className={`state-tag state-${selectedVault.chainStatus.lifecycle.toLowerCase()}`}
                      >
                        {selectedVault.chainStatus.lifecycle}
                      </span>
                    </div>
                    <p className="muted">
                      {selectedVault.chainStatus.lifecycle === "UNUSED" &&
                        "全新一次性密钥对：可安全转入资金，未来仅能执行一次 Sweep 签发。"}
                      {selectedVault.chainStatus.lifecycle === "FUNDED" &&
                        `链上存在 ${selectedVault.chainStatus.liveCellCount} 个 Live Cell（共 ${formatCkb(selectedVault.chainStatus.balanceShannons)} CKB），准备就绪可一次性全额扫空。`}
                      {selectedVault.chainStatus.lifecycle === "BURNED" &&
                        "已签名并永久销毁：WOTS 私钥已被本地熔断锁死，绝不会二次签署新消息。"}
                    </p>
                  </div>
                  <div className="balance-big num-tabular">
                    {formatCkb(selectedVault.chainStatus.balanceShannons)} <span>CKB</span>
                  </div>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">
                      Vault 地址 ({activeDeployment?.network.toUpperCase()})
                    </span>
                    <div className="kv-val mono-sm">
                      <span>{selectedVault.address}</span>
                      <div className="kv-actions">
                        <button
                          className="btn-link"
                          onClick={() => copyText(selectedVault.address, "Vault 地址")}
                        >
                          复制
                        </button>
                        {activeDeployment?.network === "testnet" && (
                          <a
                            className="btn-link"
                            href="https://faucet.nervos.org/"
                            target="_blank"
                            rel="noreferrer"
                          >
                            Testnet 水龙头 ↗
                          </a>
                        )}
                      </div>
                    </div>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">
                      lock.args (32B{" "}
                      {selectedVault.variant === "wots-c"
                        ? "= pk_seed[16] || pk_root[16]"
                        : "= SHA256(pk_root || pub_seed)"}
                      )
                    </span>
                    <div className="kv-val mono-sm">
                      <span>{selectedVault.lockArgsHex}</span>
                      <button
                        className="btn-link"
                        onClick={() => copyText(selectedVault.lockArgsHex, "lock.args")}
                      >
                        复制
                      </button>
                    </div>
                  </div>
                </div>
              </section>

              {selectedVault.chainStatus.lifecycle !== "BURNED" && (
                <section className="panel">
                  <div className="panel-head-inline">
                    <h3>
                      从 Sponsor 快捷注资（{activeDeployment?.network.toUpperCase()}）
                    </h3>
                    {sponsorInfo && (
                      <span className="muted-sm num-tabular">
                        Sponsor 可用：{formatCkb(sponsorInfo.balanceShannons)} CKB
                      </span>
                    )}
                  </div>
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
                      disabled={!!busyAction || !client}
                    >
                      向 Vault #{selectedVault.index} 转入 {fundAmount} CKB
                    </button>
                  </div>
                </section>
              )}

              {selectedVault.chainStatus.lifecycle === "FUNDED" && (
                <section className="panel">
                  <div className="panel-head-inline">
                    <h3>一次性全额扫空（One-Off Sweep）</h3>
                    <div className="segmented" aria-label="Sighash Mode">
                      <button
                        type="button"
                        className={`seg-btn ${sighashMode === "partial" ? "seg-active" : ""}`}
                        onClick={() => {
                          setSighashMode("partial");
                          setPrepared(null);
                        }}
                      >
                        Partial Sighash (0x01 · 免重签提费)
                      </button>
                      <button
                        type="button"
                        className={`seg-btn ${sighashMode === "all" ? "seg-active" : ""}`}
                        onClick={() => {
                          setSighashMode("all");
                          setPrepared(null);
                        }}
                      >
                        Full TX All (0x00 · RFC 446)
                      </button>
                    </div>
                  </div>

                  <p className="muted">
                    {sighashMode === "partial"
                      ? "Partial 模式仅锁定 Vault Input 与 Output[0] 全额转账，手续费由外部 Sponsor 支付；广播后无需再碰 WOTS 私钥即可无限次 Bump Fee。"
                      : "Full TX All 模式由 Vault 自身扣除交易手续费并锁定整笔交易，适用于简单单人扫空。"}
                  </p>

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
                      <label>初始 Sponsor 手续费（shannons · 设低可演示 Mempool 卡单提费）</label>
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
                      disabled={!!busyAction || !destAddress.trim() || !client}
                    >
                      预构造交易 & 预览 v1/v2 哈希链
                    </button>
                  ) : (
                    <div className="confirm-box">
                      <div className="confirm-grid">
                        <div>
                          <span className="kv-key">
                            待签消息摘要 (
                            {prepared.sighashMode === "partial"
                              ? "PartialSingle 0x01"
                              : "CKB_TX_MESSAGE_ALL 0x00"}
                            )
                          </span>
                          <div className="mono-xs">{prepared.messageDigestHex}</div>
                        </div>
                        <div>
                          <span className="kv-key">Output[0] 到账金额 / 费用归属</span>
                          <div className="mono-sm num-tabular">
                            {formatCkb(prepared.outputShannons)} CKB（
                            {prepared.sighashMode === "partial"
                              ? `Vault 零扣费；Sponsor 付 ${Number(partialInitFee || 0).toLocaleString()} shannons`
                              : `Vault 扣费 ${formatCkb(prepared.feeShannons)} CKB`}
                            ）
                          </div>
                        </div>
                      </div>
                      <div className="btn-row">
                        <button
                          className="btn btn-danger"
                          onClick={handleSignAndSweep}
                          disabled={!!busyAction}
                        >
                          单次签名并广播 Sweep（不可逆销毁密钥）
                        </button>
                        <button
                          className="btn btn-ghost"
                          onClick={() => setPrepared(null)}
                          disabled={!!busyAction}
                        >
                          取消
                        </button>
                      </div>
                    </div>
                  )}
                </section>
              )}

              {selectedVault.chainStatus.lifecycle === "BURNED" && (
                <section className="panel panel-burned">
                  <div className="panel-head-inline">
                    <h3>已销毁回执（Burned Receipt）</h3>
                    {selectedVault.burnRecord && (
                      <div className="kv-actions">
                        <span className={`tx-status tx-${burnedTxStatus}`}>
                          链上状态: {burnedTxStatus}
                        </span>
                        <button
                          className="btn btn-ghost btn-sm"
                          onClick={() => {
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
                      <div className="kv-list">
                        <div className="kv-row">
                          <span className="kv-key">
                            最新交易 Tx Hash（已提费 {selectedVault.burnRecord.bumpCount} 次）
                          </span>
                          <div className="kv-val mono-sm">
                            <span>{selectedVault.burnRecord.txHash}</span>
                            {explorerTxUrl(selectedVault.burnRecord.txHash) && (
                              <a
                                className="btn-link"
                                href={explorerTxUrl(selectedVault.burnRecord.txHash) ?? "#"}
                                target="_blank"
                                rel="noreferrer"
                              >
                                Explorer ↗
                              </a>
                            )}
                          </div>
                        </div>
                        <div className="kv-row">
                          <span className="kv-key">收款地址 & 模式</span>
                          <div className="kv-val mono-sm">
                            <span>{selectedVault.burnRecord.destination}</span>
                            <span className="pill">
                              {selectedVault.burnRecord.sighashMode === "partial"
                                ? "Partial 0x01"
                                : "All 0x00"}
                            </span>
                          </div>
                        </div>
                        <div className="kv-row">
                          <span className="kv-key">CKB-VM 实测消耗 & 签名规格</span>
                          <div className="kv-val num-tabular">
                            <span>
                              {selectedVault.burnRecord.cycles != null
                                ? `${selectedVault.burnRecord.cycles.toLocaleString()} cycles`
                                : "未记录"}
                              {" · "}Witness {selectedVault.burnRecord.witnessBytes} B
                              {selectedVault.burnRecord.ctr != null
                                ? ` · ctr=${selectedVault.burnRecord.ctr}`
                                : ""}
                              {selectedVault.burnRecord.lastFeeShannons != null
                                ? ` · Fee ${selectedVault.burnRecord.lastFeeShannons.toLocaleString()} shannons`
                                : ""}
                            </span>
                          </div>
                        </div>
                      </div>

                      {selectedVault.burnRecord.sighashMode === "partial" &&
                        selectedVault.burnRecord.witnessLockHex &&
                        selectedVault.burnRecord.partialInputs.length > 0 &&
                        selectedVault.burnRecord.partialOutputShannons && (
                          <div className="bump-box">
                            <div className="panel-head-inline">
                              <h4>Partial Sighash 一键提费（Bump Fee · RBF）</h4>
                              <span className="pill">冻结签名 {selectedVault.burnRecord.witnessBytes} B</span>
                            </div>
                            <p className="muted">
                              WOTS 私钥已永久锁定销毁；以下提费完全复用已冻结的{" "}
                              {selectedVault.burnRecord.witnessBytes} B 签名原文，仅更换外部 Sponsor
                              手续费与找零，绝不二次签名。
                            </p>

                            {burnedTxStatus === "committed" ? (
                              <div className="committed-note">
                                该笔交易已在链上完成最终确认（committed），Vault Cell 已消费清零，无需继续提费。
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
                                  disabled={!!busyAction || !client}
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
                    <span className="mono-xs">
                      摘要：{dualInspection.v2.messageDigestHex}
                    </span>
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
            <div className="panel">正在初始化 Vault 视图...</div>
          )}
        </main>
      </div>
    </div>
  );
}
