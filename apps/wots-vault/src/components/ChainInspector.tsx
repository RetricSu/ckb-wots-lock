import { useEffect, useState } from "react";
import { ArrowRight, Cpu, Lock, ShieldCheck } from "lucide-react";
import type { DualChainInspection, SighashMode, VaultVariant } from "../types";

interface ChainInspectorProps {
  dual: DualChainInspection;
  activeVariant: VaultVariant;
  sighashMode?: SighashMode;
  actualCycles?: number | null;
  lockArgsHex?: string | null;
}

type InspectorTab = "v2" | "v1" | "compare";

function shortHex(hex?: string | null, head = 8, tail = 6): string {
  if (!hex) return "script.args";
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}...${hex.slice(-tail)}`;
}

export function ChainInspector({
  dual,
  activeVariant,
  sighashMode,
  actualCycles,
  lockArgsHex,
}: ChainInspectorProps) {
  const [tab, setTab] = useState<InspectorTab>(activeVariant === "wots-c" ? "v2" : "v1");
  const [selectedChain, setSelectedChain] = useState<number>(0);

  useEffect(() => {
    setTab(activeVariant === "wots-c" ? "v2" : "v1");
    setSelectedChain(0);
  }, [activeVariant]);

  const handleTabSwitch = (next: InspectorTab) => {
    setTab(next);
    setSelectedChain(0);
  };

  const { v1, v2 } = dual;
  const v2BarPct = Math.max(8, Math.round((v2.witnessLockBytes / v1.witnessLockBytes) * 100));
  const isPartial = sighashMode === "partial";

  // Clamp selectedChain for whichever mode is active
  const v1AllDigits = [...v1.messageDigits, ...v1.checksumDigits];
  const activeV2Idx = Math.min(selectedChain, Math.max(0, v2.digits.length - 1));
  const activeV1Idx = Math.min(selectedChain, Math.max(0, v1AllDigits.length - 1));

  const microMax = tab === "v1" ? 15 : 255;
  const microDigit = tab === "v1" ? (v1AllDigits[activeV1Idx] ?? 0) : (v2.digits[activeV2Idx] ?? 0);
  const microRecover = microMax - microDigit;
  const microPct = (microDigit / microMax) * 100;
  const microIsCsum = tab === "v1" && activeV1Idx >= v1.messageDigits.length;
  const microLabel =
    tab === "v1"
      ? microIsCsum
        ? `校验链 C${activeV1Idx - v1.messageDigits.length} (#${activeV1Idx})`
        : `消息链 #${activeV1Idx}`
      : `字节链 #${activeV2Idx}`;

  return (
    <div className="inspector-root">
      {/* Top Mode Switcher */}
      <div className="inspector-header">
        <div className="inspector-title-wrap">
          <div className="inspector-icon-badge" aria-hidden="true">
            <Cpu size={15} strokeWidth={1.9} />
          </div>
          <div>
            <h3>WOTS 透明验签面板</h3>
            <p className="muted">
              {tab === "v2" &&
                "不需要背公式：选下面任意一条链，看懂“私钥只走前半段、链上 VM 补完后半段”就知道为什么不能伪造。"}
              {tab === "v1" &&
                "RFC 8391 标准教学基线：64 条 4-bit 消息链 + 3 条 Checksum 校验链，与 v2 同摘要可随时切换对照。"}
              {tab === "compare" &&
                "对同一笔交易 32B 消息摘要，直接对比 v1 标准基线与 v2 极简剪枝的体积、哈希开销与真实 cycles。"}
            </p>
          </div>
        </div>

        <div className="badge-row">
          <div className="segmented" role="tablist" aria-label="Inspector View">
            <button
              type="button"
              role="tab"
              aria-selected={tab === "v2"}
              className={`seg-btn ${tab === "v2" ? "seg-active" : ""}`}
              onClick={() => handleTabSwitch("v2")}
            >
              v2 WOTS+C (16 链)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "v1"}
              className={`seg-btn ${tab === "v1" ? "seg-active" : ""}`}
              onClick={() => handleTabSwitch("v1")}
            >
              v1 RFC 8391 (67 链)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "compare"}
              className={`seg-btn ${tab === "compare" ? "seg-active" : ""}`}
              onClick={() => handleTabSwitch("compare")}
            >
              v1 vs v2 对比
            </button>
          </div>
          {actualCycles != null && (
            <span className="ok-badge ok-badge-funded num-tabular">
              实测 {actualCycles.toLocaleString()} cycles
            </span>
          )}
        </div>
      </div>

      {/* ==================== v2 & v1 Visual Walkthrough ==================== */}
      {tab !== "compare" && (
        <>
          {/* Layer A: 4-Step End-to-End Pipeline */}
          <div className="wots-steps" aria-label="签名与链上验签全流程">
            <div className="wots-step">
              <div className="wots-step-head">
                <span className="wots-step-num">1</span>
                <strong>交易摘要 (32 B)</strong>
              </div>
              <div className="wots-step-val mono num-tabular">
                {shortHex(tab === "v2" ? v2.messageDigestHex : v1.messageDigestHex, 10, 6)}
              </div>
              <span className="wots-step-sub">
                {isPartial ? "Partial 0x01（只锁 Input + Output[0]）" : "RFC 446（锁定整笔交易）"}
              </span>
            </div>

            <div className="wots-step">
              <div className="wots-step-head">
                <span className="wots-step-num">2</span>
                <strong>
                  {tab === "v2"
                    ? `枚举微调 (ctr = ${v2.ctr.toLocaleString()})`
                    : `拆链 + 校验和 (${v1.checksumValue})`}
                </strong>
              </div>
              <div className="wots-step-val num-tabular">
                {tab === "v2" ? "16 条链步数和锁定 2,040" : `64 消息链 + 3 Checksum 链`}
              </div>
              <span className="wots-step-sub">
                {tab === "v2" ? "总和守恒，无需 Checksum 链" : `校验和 ${v1.checksumValue} / 960 防往前推`}
              </span>
            </div>

            <div className="wots-step">
              <div className="wots-step-head">
                <span className="wots-step-num">3</span>
                <strong>
                  封装见证 ({tab === "v2" ? v2.witnessLockBytes : v1.witnessLockBytes} B)
                </strong>
              </div>
              <div className="wots-step-val num-tabular">
                {tab === "v2"
                  ? `${isPartial ? "1B+" : ""}32B 盐 + 4B ctr + 16 节点`
                  : `${isPartial ? "1B+" : ""}32B 种子 + 67 节点`}
              </div>
              <span className="wots-step-sub">写入交易 Witness 发送给矿工</span>
            </div>

            <div className="wots-step">
              <div className="wots-step-head">
                <span className="wots-step-num">4</span>
                <strong>CKB-VM 链上核对</strong>
              </div>
              <div className="wots-step-val mono num-tabular">
                匹配 {shortHex(lockArgsHex, 6, 6)}
              </div>
              <span className="wots-step-sub num-tabular">
                VM 补跑剩余 {tab === "v2" ? v2.recoverySteps.toLocaleString() : v1.recoverySteps.toLocaleString()} 步恢复公钥
              </span>
            </div>
          </div>

          {/* Layer B: Single-Chain Microscope */}
          <section className="microscope-card" aria-label="单链放大镜">
            <div className="microscope-head">
              <div className="micro-title-group">
                <span className={`ok-badge ${microIsCsum ? "ok-badge-pending" : "ok-badge-funded"} num-tabular`}>
                  {microLabel}
                </span>
                <h4>单链放大镜：签名怎么走，链上怎么验？</h4>
              </div>
              <span className="micro-step-summary num-tabular">
                签名止步第 <strong>{microDigit}</strong> 步 / 链长 <strong>{microMax}</strong> 步
              </span>
            </div>

            <div className="micro-diagram">
              <div className="micro-endpoint">
                <span className="micro-node-tag">
                  <Lock size={11} />
                  <span>私钥起点</span>
                </span>
                <strong className="mono num-tabular">
                  sk[{tab === "v1" ? activeV1Idx : activeV2Idx}]
                </strong>
                <span className="micro-endpoint-sub">第 0 步 · 仅本地可见</span>
              </div>

              <div className="micro-middle">
                <div className="micro-labels num-tabular">
                  <span className={microIsCsum ? "micro-lbl-csum" : "micro-lbl-sign"}>
                    钱包本地哈希 {microDigit} 次 →
                  </span>
                  <span className="micro-lbl-recover">
                    链上 CKB-VM 补跑 {microRecover} 次 →
                  </span>
                </div>

                <div className="micro-track-wrap">
                  <div className="micro-track">
                    <div
                      className={`micro-fill ${microIsCsum ? "micro-fill-csum" : ""}`}
                      style={{ width: `${microPct}%` }}
                    />
                  </div>
                  <div
                    className="micro-sig-marker"
                    style={{ left: `${Math.min(92, Math.max(8, microPct))}%` }}
                  >
                    <span className="micro-sig-pin" />
                    <span className="micro-sig-tag mono num-tabular">
                      sig[{tab === "v1" ? activeV1Idx : activeV2Idx}] · 第 {microDigit} 步
                    </span>
                  </div>
                </div>

                <div className="micro-direction-hint">
                  <span>哈希单向前进 (→ 极快，← 无法倒推)</span>
                </div>
              </div>

              <div className="micro-endpoint micro-endpoint-right">
                <span className="micro-node-tag">
                  <ShieldCheck size={11} />
                  <span>公钥终点</span>
                </span>
                <strong className="mono num-tabular">
                  pk[{tab === "v1" ? activeV1Idx : activeV2Idx}]
                </strong>
                <span className="micro-endpoint-sub">第 {microMax} 步 · 汇总核对 lock.args</span>
              </div>
            </div>

            <div className="micro-invariant">
              <ArrowRight size={14} className="micro-inv-icon" />
              <div>
                <strong>为什么没法伪造？为什么只签一次？</strong>{" "}
                {tab === "v2"
                  ? "单向哈希只能从左往右算，拿到 sig 后黑客可以继续往前推，但绝对算不出更靠左的节点。v2 把 16 条链步数之和死死锁在 2,040：任何新消息若把某条链的签名步数改大，必有另一条链步数变小（需要倒推哈希），因此绝对伪造不出来；但如果同一把私钥对两笔不同交易签名，暴露出的两条更早节点会打破这一防线——所以必须用完即焚。"
                  : `单向哈希只能往前算、不能倒推。RFC 8391 额外附带 3 条校验链记录剩余步数之和（当前为 ${v1.checksumValue}）：任何人把某个消息位往后推，校验和必然减小（需要倒推校验链上的哈希），因此无法伪造；同一把私钥同样绝不能签发第二笔交易。`}
              </div>
            </div>
          </section>

          {/* Layer C: Interactive Chain Matrix */}
          <div className="chain-matrix-section">
            <div className="chain-matrix-head">
              <span className="chain-matrix-prompt">
                点击下方任意一条链，在上方放大镜中透视它的签名步数与补跑计算：
              </span>
              <div className="legend-row">
                <span className="legend-item">
                  <span className="dot dot-sign" /> 钱包签名 (0 → d)
                </span>
                <span className="legend-item">
                  <span className="dot dot-recover" /> 链上补跑 (d → {microMax})
                </span>
                {tab === "v1" && (
                  <span className="legend-item">
                    <span className="dot dot-csum" /> Checksum 校验链
                  </span>
                )}
              </div>
            </div>

            {tab === "v2" ? (
              <div className="chains-grid-c">
                {v2.digits.map((digit, idx) => {
                  const pct = (digit / 255) * 100;
                  const isActive = idx === activeV2Idx;
                  return (
                    <button
                      key={idx}
                      type="button"
                      aria-pressed={isActive}
                      onClick={() => setSelectedChain(idx)}
                      className={`chain-cell-c ${isActive ? "chain-cell-active" : ""}`}
                      title={`链 #${idx}: 签名推进 ${digit} 步，链上补跑 ${255 - digit} 步`}
                    >
                      <div className="chain-top-c">
                        <span className="chain-idx">#{idx}</span>
                        <span className="chain-byte num-tabular">
                          {digit}{" "}
                          <span className="chain-hex">
                            0x{digit.toString(16).padStart(2, "0").toUpperCase()}
                          </span>
                        </span>
                      </div>
                      <div className="chain-bar">
                        <div className="chain-fill-sign" style={{ width: `${pct}%` }} />
                      </div>
                      <div className="chain-sub num-tabular">补跑 +{255 - digit} 步</div>
                    </button>
                  );
                })}
              </div>
            ) : (
              <div className="chains-grid">
                {v1.messageDigits.map((digit, idx) => {
                  const isActive = idx === activeV1Idx;
                  return (
                    <button
                      key={idx}
                      type="button"
                      aria-pressed={isActive}
                      onClick={() => setSelectedChain(idx)}
                      className={`chain-cell ${isActive ? "chain-cell-active" : ""}`}
                      title={`消息链 #${idx}: 签名推进 ${digit} 步，链上补跑 ${15 - digit} 步`}
                    >
                      <div className="chain-top">
                        <span>#{idx}</span>
                        <span className="num-tabular">{digit.toString(16).toUpperCase()}</span>
                      </div>
                      <div className="chain-bar">
                        <div
                          className="chain-fill-sign"
                          style={{ width: `${(digit / 15) * 100}%` }}
                        />
                      </div>
                    </button>
                  );
                })}
                {v1.checksumDigits.map((digit, idx) => {
                  const fullIdx = v1.messageDigits.length + idx;
                  const isActive = fullIdx === activeV1Idx;
                  return (
                    <button
                      key={`c-${idx}`}
                      type="button"
                      aria-pressed={isActive}
                      onClick={() => setSelectedChain(fullIdx)}
                      className={`chain-cell chain-cell-csum ${isActive ? "chain-cell-active" : ""}`}
                      title={`Checksum 链 C${idx}: 签名推进 ${digit} 步，链上补跑 ${15 - digit} 步`}
                    >
                      <div className="chain-top">
                        <span>C{idx}</span>
                        <span className="num-tabular">{digit.toString(16).toUpperCase()}</span>
                      </div>
                      <div className="chain-bar">
                        <div
                          className="chain-fill-csum"
                          style={{ width: `${(digit / 15) * 100}%` }}
                        />
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </>
      )}

      {/* ==================== Comparison View ==================== */}
      {tab === "compare" && (
        <>
          <div className="size-visual-box">
            <div className="size-row">
              <span className="size-label">v1 RFC 8391 Witness</span>
              <div className="size-track">
                <div className="size-bar-v1" style={{ width: "100%" }} />
              </div>
              <span className="size-val num-tabular">
                {v1.witnessLockBytes.toLocaleString()} B
              </span>
            </div>
            <div className="size-row">
              <span className="size-label">v2 WOTS+C Witness</span>
              <div className="size-track">
                <div className="size-bar-v2" style={{ width: `${v2BarPct}%` }} />
              </div>
              <span className="size-val size-val-accent num-tabular">
                {v2.witnessLockBytes.toLocaleString()} B (缩小{" "}
                {(v1.witnessLockBytes / v2.witnessLockBytes).toFixed(2)}×)
              </span>
            </div>
          </div>

          <div className="compare-wrap">
            <table className="compare-table">
              <thead>
                <tr>
                  <th>对比维度</th>
                  <th>v1：RFC 8391 WOTS+</th>
                  <th>v2：One-Off WOTS+C (推荐)</th>
                  <th>优化收益</th>
                </tr>
              </thead>
              <tbody className="num-tabular">
                <tr>
                  <td>Witness 锁定载荷大小</td>
                  <td>{v1.witnessLockBytes.toLocaleString()} B</td>
                  <td>{v2.witnessLockBytes.toLocaleString()} B</td>
                  <td className="delta-good">
                    缩小 {(v1.witnessLockBytes / v2.witnessLockBytes).toFixed(2)}×
                  </td>
                </tr>
                <tr>
                  <td>哈希链总数</td>
                  <td>67 条（64 + 3 Checksum）</td>
                  <td>16 条（无 Checksum 链）</td>
                  <td className="delta-good">减少 51 条链</td>
                </tr>
                <tr>
                  <td>防向前推进篡改</td>
                  <td>3 条 Checksum 链（w = 16）</td>
                  <td>4B Grinding ctr = {v2.ctr}（SWN = 2040）</td>
                  <td className="delta-good">零 Checksum 字节</td>
                </tr>
                <tr>
                  <td>单步哈希与根压缩</td>
                  <td>Robust 3 SHA-256 / 步 + L-tree</td>
                  <td>Simple 预热 1 SHA-256 / 步 + 扁平压缩</td>
                  <td className="delta-good">消去 Bitmask 与 L-tree</td>
                </tr>
                <tr>
                  <td>本次摘要预估 SHA-256</td>
                  <td>{v1.estSha256Calls.toLocaleString()} 次</td>
                  <td>{v2.estSha256Calls.toLocaleString()} 次</td>
                  <td
                    className={
                      v2.estSha256Calls <= v1.estSha256Calls ? "delta-good" : "delta-neutral"
                    }
                  >
                    {v2.estSha256Calls <= v1.estSha256Calls
                      ? `减少 ${(((v1.estSha256Calls - v2.estSha256Calls) / v1.estSha256Calls) * 100).toFixed(1)}%`
                      : `+${v2.estSha256Calls - v1.estSha256Calls} 次 (单步更轻，cycles 仍低)`}
                  </td>
                </tr>
                <tr>
                  <td>实测 CKB-VM Cycles（单输入）</td>
                  <td>14.6M ~ 18.9M</td>
                  <td>9.79M ~ 10.4M</td>
                  <td className="delta-good">节省约 33% ~ 45% Cycles</td>
                </tr>
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
