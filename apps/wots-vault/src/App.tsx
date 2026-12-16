import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { ccc } from "@ckb-ccc/core";
import {
  DEVNET_ACCOUNT_1_ADDRESS,
  buildVaultLockScript,
  createDevnetClient,
  fetchVaultChainStatus,
  finalizeAndBroadcastSweep,
  formatCkb,
  fundVaultFromDevnetFaucet,
  prepareSweepTx,
  vaultLockToAddress,
  type PreparedSweepTx,
} from "./ckb";
import { ChainInspector } from "./components/ChainInspector";
import type {
  ChainInspection,
  DeploymentConfig,
  SignVaultResult,
  VaultChainStatus,
  VaultInfo,
  WalletSnapshot,
} from "./types";

interface VaultView extends VaultInfo {
  address: string;
  chainStatus: VaultChainStatus;
  liveCells: ccc.Cell[];
}

export function App() {
  const [deployment, setDeployment] = useState<DeploymentConfig | null>(null);
  const [client, setClient] = useState<ccc.ClientPublicTestnet | null>(null);
  const [tipBlock, setTipBlock] = useState<string>("-");
  const [wallet, setWallet] = useState<WalletSnapshot | null>(null);
  const [vaultViews, setVaultViews] = useState<VaultView[]>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

  const [destAddress, setDestAddress] = useState<string>(DEVNET_ACCOUNT_1_ADDRESS);
  const [fundAmount, setFundAmount] = useState<string>("500");
  const [prepared, setPrepared] = useState<PreparedSweepTx | null>(null);
  const [previewInspection, setPreviewInspection] = useState<ChainInspection | null>(null);
  const [showInspector, setShowInspector] = useState<boolean>(true);
  const [showSeedModal, setShowSeedModal] = useState<boolean>(false);
  const [seedInput, setSeedInput] = useState<string>("");

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const syncChain = useCallback(
    async (snap: WalletSnapshot, dep: DeploymentConfig, ckbClient: ccc.ClientPublicTestnet) => {
      const tip = await ckbClient.getTip();
      setTipBlock(tip.toString());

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

  const bootstrap = useCallback(async () => {
    try {
      setBusyAction("正在连接 Devnet 与加载部署配置...");
      const [dep, snap] = await Promise.all([
        invoke<DeploymentConfig>("get_deployment_config"),
        invoke<WalletSnapshot>("load_wallet"),
      ]);
      const ckbClient = await createDevnetClient(dep.rpcUrl);
      setDeployment(dep);
      setClient(ckbClient);
      setWallet(snap);
      await syncChain(snap, dep, ckbClient);
      setNotice(null);
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  }, [syncChain]);

  useEffect(() => {
    void bootstrap();
  }, [bootstrap]);

  const selectedVault = useMemo(
    () => vaultViews.find((v) => v.index === selectedIndex) ?? vaultViews[0] ?? null,
    [vaultViews, selectedIndex],
  );

  useEffect(() => {
    setPrepared(null);
    setPreviewInspection(null);
  }, [selectedIndex, selectedVault?.chainStatus.balanceShannons]);

  const handleRefresh = async () => {
    if (!wallet || !deployment || !client) return;
    try {
      setBusyAction("正在同步链上 Cell 状态...");
      const freshWallet = await invoke<WalletSnapshot>("load_wallet");
      setWallet(freshWallet);
      await syncChain(freshWallet, deployment, client);
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleCreateVault = async () => {
    if (!deployment || !client) return;
    try {
      setBusyAction("正在派生新的 One-Off Vault...");
      const snap = await invoke<WalletSnapshot>("create_next_vault");
      setWallet(snap);
      const newest = snap.vaults[snap.vaults.length - 1];
      setSelectedIndex(newest.index);
      await syncChain(snap, deployment, client);
      setNotice({ kind: "ok", text: `已派生 Vault #${newest.index}` });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleFundFromFaucet = async () => {
    if (!selectedVault || !client || !wallet || !deployment) return;
    if (selectedVault.chainStatus.lifecycle === "BURNED") {
      setNotice({
        kind: "err",
        text: "该 Vault 已经销毁（BURNED），严禁再往已签过名的地址转入资金！",
      });
      return;
    }
    const amt = Number(fundAmount);
    if (!Number.isFinite(amt) || amt < 61) {
      setNotice({ kind: "err", text: "注资金额需 >= 61 CKB（Cell 最小占用容量）" });
      return;
    }
    try {
      setBusyAction(`正在从 Devnet 账户 #0 向 Vault #${selectedVault.index} 转入 ${amt} CKB...`);
      const txHash = await fundVaultFromDevnetFaucet(client, selectedVault.address, amt);
      await syncChain(wallet, deployment, client);
      setNotice({
        kind: "ok",
        text: `注资成功并上链确认：${txHash}`,
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handlePrepareSweep = async () => {
    if (!selectedVault || !client || !deployment) return;
    try {
      setBusyAction("正在组装 Sweep 交易并计算 CKB_TX_MESSAGE_ALL...");
      const prep = await prepareSweepTx(
        client,
        deployment,
        selectedVault.liveCells,
        destAddress,
      );
      const inspection = await invoke<ChainInspection>("preview_message_chains", {
        messageDigestHex: prep.messageDigestHex,
      });
      setPrepared(prep);
      setPreviewInspection(inspection);
      setShowInspector(true);
      setNotice({
        kind: "ok",
        text: "交易摘要已就绪：可展开下方原理透视检查 67 条哈希链步数，确认无误后单次签名广播。",
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleSignAndSweep = async () => {
    if (!selectedVault || !prepared || !client || !deployment) return;
    if (selectedVault.chainStatus.lifecycle === "BURNED") {
      setNotice({ kind: "err", text: "Vault 已销毁，拒绝再次签名。" });
      return;
    }
    try {
      setBusyAction(`正在用 Vault #${selectedVault.index} 单次签名并永久标记 Burned...`);
      const signRes = await invoke<SignVaultResult>("sign_vault_tx", {
        index: selectedVault.index,
        messageDigestHex: prepared.messageDigestHex,
        txHash: prepared.txHash,
        destination: destAddress.trim(),
      });

      setBusyAction("正在估算 Cycles 并广播至 offckb Devnet...");
      const { txHash, cycles } = await finalizeAndBroadcastSweep(
        client,
        prepared,
        signRes.witnessLockHex,
      );

      await invoke("update_burn_receipt", {
        index: selectedVault.index,
        txHash,
        cycles,
      });

      const freshWallet = await invoke<WalletSnapshot>("load_wallet");
      setWallet(freshWallet);
      await syncChain(freshWallet, deployment, client);
      setPrepared(null);
      setNotice({
        kind: "ok",
        text: `Sweep 交易已上链确认！Tx: ${txHash}（消耗 ${cycles?.toLocaleString() ?? "?"} cycles）`,
      });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleImportSeed = async () => {
    if (!deployment || !client) return;
    try {
      setBusyAction("正在导入 Master Seed...");
      const snap = await invoke<WalletSnapshot>("import_master_seed", {
        seedHex: seedInput,
      });
      setWallet(snap);
      setSelectedIndex(0);
      setShowSeedModal(false);
      setSeedInput("");
      await syncChain(snap, deployment, client);
      setNotice({ kind: "ok", text: "已导入 Master Seed 并重置本地 Vault 视图" });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    } finally {
      setBusyAction(null);
    }
  };

  const handleResetWallet = async () => {
    if (!deployment || !client) return;
    try {
      setBusyAction("正在生成全新随机 Master Seed...");
      const snap = await invoke<WalletSnapshot>("reset_new_wallet");
      setWallet(snap);
      setSelectedIndex(0);
      setShowSeedModal(false);
      await syncChain(snap, deployment, client);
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

  const activeInspection = useMemo(() => {
    if (previewInspection) return previewInspection;
    return null;
  }, [previewInspection]);

  useEffect(() => {
    if (
      selectedVault?.burnRecord &&
      !previewInspection
    ) {
      void invoke<ChainInspection>("preview_message_chains", {
        messageDigestHex: selectedVault.burnRecord.messageDigestHex,
      }).then(setPreviewInspection);
    }
  }, [selectedVault, previewInspection]);

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-badge">PQ</span>
          <div>
            <h1>WOTS+ One-Off Vault</h1>
            <p className="muted-sm">
              RFC 8391 SHA2-256 一次性抗量子保险库 · CKB_TX_MESSAGE_ALL (RFC 446)
            </p>
          </div>
        </div>
        <div className="topbar-right">
          <div className="status-chip">
            <span className={client ? "led led-on" : "led led-off"} />
            <span>
              {deployment ? `${deployment.network.toUpperCase()} · Block #${tipBlock}` : "未连接"}
            </span>
          </div>
          <button className="btn btn-ghost" onClick={handleRefresh} disabled={!!busyAction}>
            刷新链上状态
          </button>
          <button
            className="btn btn-ghost"
            onClick={() => setShowSeedModal(true)}
            disabled={!!busyAction}
          >
            Master Seed
          </button>
        </div>
      </header>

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
            <button className="btn btn-primary btn-sm" onClick={handleCreateVault} disabled={!!busyAction}>
              + 新建 Vault
            </button>
          </div>

          <div className="vault-list">
            {vaultViews.map((v) => (
              <button
                key={v.index}
                className={`vault-item ${v.index === selectedVault?.index ? "vault-item-active" : ""}`}
                onClick={() => setSelectedIndex(v.index)}
              >
                <div className="vault-item-top">
                  <span className="vault-name">Vault #{v.index}</span>
                  <span className={`state-tag state-${v.chainStatus.lifecycle.toLowerCase()}`}>
                    {v.chainStatus.lifecycle}
                  </span>
                </div>
                <div className="vault-balance">{formatCkb(v.chainStatus.balanceShannons)} CKB</div>
                <div className="vault-args-preview">{v.lockArgsHex.slice(0, 18)}...</div>
              </button>
            ))}
          </div>

          {deployment && (
            <div className="dep-card">
              <div className="dep-title">已部署合约 (Devnet Type ID)</div>
              <div className="mono-xs" title={deployment.codeHash}>
                code_hash: {deployment.codeHash.slice(0, 14)}...{deployment.codeHash.slice(-8)}
              </div>
              <div className="mono-xs" title={deployment.depTxHash}>
                dep_tx: {deployment.depTxHash.slice(0, 14)}...{deployment.depTxHash.slice(-8)}
              </div>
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
                      <h2>Vault #{selectedVault.index}</h2>
                      <span
                        className={`state-tag state-${selectedVault.chainStatus.lifecycle.toLowerCase()}`}
                      >
                        {selectedVault.chainStatus.lifecycle}
                      </span>
                    </div>
                    <p className="muted">
                      {selectedVault.chainStatus.lifecycle === "UNUSED" &&
                        "全新一次性密钥对：可放心向此地址转入资产，未来仅能执行一次 Sweep。"}
                      {selectedVault.chainStatus.lifecycle === "FUNDED" &&
                        `链上有 ${selectedVault.chainStatus.liveCellCount} 个 Live Cell（共 ${formatCkb(selectedVault.chainStatus.balanceShannons)} CKB），准备就绪可一次性全额扫空。`}
                      {selectedVault.chainStatus.lifecycle === "BURNED" &&
                        "已使用并永久销毁：WOTS+ 私钥已签发过一次签名，钱包层已硬锁死禁止再次签名。"}
                    </p>
                  </div>
                  <div className="balance-big">
                    {formatCkb(selectedVault.chainStatus.balanceShannons)} <span>CKB</span>
                  </div>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">地址 (ckb-wots-lock)</span>
                    <div className="kv-val mono-sm">
                      <span>{selectedVault.address}</span>
                      <button
                        className="btn-link"
                        onClick={() => copyText(selectedVault.address, "Vault 地址")}
                      >
                        复制
                      </button>
                    </div>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">lock.args (32B)</span>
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
                  <div className="kv-row">
                    <span className="kv-key">L-tree pk_root</span>
                    <div className="kv-val mono-sm">{selectedVault.pkRootHex}</div>
                  </div>
                </div>
              </section>

              {selectedVault.chainStatus.lifecycle !== "BURNED" && (
                <section className="panel">
                  <h3>Devnet 狗粮注资（Account #0 水龙头）</h3>
                  <div className="inline-form">
                    <input
                      type="number"
                      min={61}
                      step={100}
                      value={fundAmount}
                      onChange={(e) => setFundAmount(e.target.value)}
                    />
                    <span className="unit-label">CKB</span>
                    <button
                      className="btn btn-secondary"
                      onClick={handleFundFromFaucet}
                      disabled={!!busyAction}
                    >
                      向 Vault #{selectedVault.index} 注资
                    </button>
                  </div>
                </section>
              )}

              {selectedVault.chainStatus.lifecycle === "FUNDED" && (
                <section className="panel">
                  <h3>一次性全额扫空（One-Off Sweep）</h3>
                  <p className="muted">
                    将本 Vault 所有 Live Cell 一次性转出到目标地址。签名后本 Vault 将立即永久锁定为
                    BURNED。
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
                      <button
                        className="btn btn-ghost btn-sm"
                        onClick={() => {
                          setDestAddress(DEVNET_ACCOUNT_1_ADDRESS);
                          setPrepared(null);
                        }}
                      >
                        填 Devnet #1
                      </button>
                    </div>
                  </div>

                  {!prepared ? (
                    <button
                      className="btn btn-primary"
                      onClick={handlePrepareSweep}
                      disabled={!!busyAction || !destAddress.trim()}
                    >
                      预构造交易 & 预览哈希链
                    </button>
                  ) : (
                    <div className="confirm-box">
                      <div className="confirm-grid">
                        <div>
                          <span className="kv-key">待签名 tx_hash</span>
                          <div className="mono-xs">{prepared.txHash}</div>
                        </div>
                        <div>
                          <span className="kv-key">CKB_TX_MESSAGE_ALL (RFC 446)</span>
                          <div className="mono-xs">{prepared.messageDigestHex}</div>
                        </div>
                        <div>
                          <span className="kv-key">实转出 / 手续费</span>
                          <div className="mono-sm">
                            {formatCkb(prepared.outputShannons)} CKB（fee:{" "}
                            {formatCkb(prepared.feeShannons)} CKB）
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
                  <h3>已销毁回执（Burned Receipt）</h3>
                  {selectedVault.burnRecord ? (
                    <div className="kv-list">
                      <div className="kv-row">
                        <span className="kv-key">消费交易 Tx Hash</span>
                        <div className="kv-val mono-sm">{selectedVault.burnRecord.txHash}</div>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">收款地址</span>
                        <div className="kv-val mono-sm">{selectedVault.burnRecord.destination}</div>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">CKB-VM 实测消耗</span>
                        <div className="kv-val">
                          {selectedVault.burnRecord.cycles != null
                            ? `${selectedVault.burnRecord.cycles.toLocaleString()} cycles`
                            : "未记录"}
                          {" · "}Witness {selectedVault.burnRecord.witnessBytes} bytes
                        </div>
                      </div>
                      <div className="kv-row">
                        <span className="kv-key">RFC 446 消息摘要</span>
                        <div className="kv-val mono-xs">
                          {selectedVault.burnRecord.messageDigestHex}
                        </div>
                      </div>
                    </div>
                  ) : (
                    <p className="muted">
                      链上历史交易已花费该 Vault（历史 Tx:{" "}
                      {selectedVault.chainStatus.historyTxHashes.join(", ") || "未知"}）。
                    </p>
                  )}
                </section>
              )}

              {activeInspection && (
                <section className="panel">
                  <div className="panel-head-inline">
                    <span className="muted-sm">
                      摘要：{activeInspection.messageDigestHex}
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
                      inspection={activeInspection}
                      actualCycles={selectedVault.burnRecord?.cycles}
                    />
                  )}
                </section>
              )}
            </>
          ) : (
            <div className="panel">正在加载 Vault...</div>
          )}
        </main>
      </div>

      {showSeedModal && wallet && (
        <div className="modal-backdrop" onClick={() => setShowSeedModal(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3>Master Seed 管理（仅限 Devnet 实验）</h3>
            <p className="muted">
              当前所有 Vault 的 sk_seed 与 pub_seed 均从该 32 字节种子确定性派生。
            </p>
            <div className="kv-row">
              <span className="kv-key">当前 Seed</span>
              <div className="kv-val mono-xs">{wallet.masterSeedHex}</div>
            </div>
            <div className="field-group">
              <label>导入已有 32B Hex Seed（注意：导入后无法感知其它设备上已用过的 Vault！）</label>
              <input
                type="text"
                placeholder="0x..."
                value={seedInput}
                onChange={(e) => setSeedInput(e.target.value)}
              />
            </div>
            <div className="btn-row">
              <button
                className="btn btn-primary"
                onClick={handleImportSeed}
                disabled={!seedInput.trim() || !!busyAction}
              >
                导入覆盖
              </button>
              <button className="btn btn-danger" onClick={handleResetWallet} disabled={!!busyAction}>
                生成全新随机 Seed
              </button>
              <button className="btn btn-ghost" onClick={() => setShowSeedModal(false)}>
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
