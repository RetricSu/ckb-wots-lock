import { useEffect, useState } from "react";
import { Cpu } from "lucide-react";
import type { DualChainInspection, SighashMode, VaultVariant } from "../types";

interface ChainInspectorProps {
  dual: DualChainInspection;
  activeVariant: VaultVariant;
  sighashMode?: SighashMode;
  actualCycles?: number | null;
}

type InspectorTab = "v2" | "v1" | "compare";

export function ChainInspector({
  dual,
  activeVariant,
  sighashMode,
  actualCycles,
}: ChainInspectorProps) {
  const [tab, setTab] = useState<InspectorTab>(activeVariant === "wots-c" ? "v2" : "v1");

  useEffect(() => {
    setTab(activeVariant === "wots-c" ? "v2" : "v1");
  }, [activeVariant]);

  const { v1, v2 } = dual;
  const v2BarPct = Math.max(8, Math.round((v2.witnessLockBytes / v1.witnessLockBytes) * 100));

  return (
    <div className="inspector-root">
      <div className="inspector-header">
        <div className="inspector-title-wrap">
          <div className="inspector-icon-badge" aria-hidden="true">
            <Cpu size={15} strokeWidth={1.9} />
          </div>
          <div>
            <h3>哈希链执行透视</h3>
            <p className="muted">
              {tab === "v2" &&
                "v2 WOTS+C 通过 4B Grinding 枚举 ctr 使 16 条字节链和恒等于 SWN = 2040，省去 Checksum 链并采用 Simple Tweak（1 SHA-256 / 步）。"}
              {tab === "v1" &&
                "v1 RFC 8391 将 32B 摘要拆为 64 个 nibble 链 + 3 条 Checksum 链；每步采用 Robust Bitmask（3 SHA-256 / 步）+ L-tree 压缩。"}
              {tab === "compare" &&
                "对同一笔交易 32B 摘要，直观对比 RFC 8391 标准基线与剪枝 WOTS+C 的见证体积及链上验签开销。"}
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
              onClick={() => setTab("v2")}
            >
              v2 WOTS+C ({v2.witnessLockBytes} B)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "v1"}
              className={`seg-btn ${tab === "v1" ? "seg-active" : ""}`}
              onClick={() => setTab("v1")}
            >
              v1 RFC 8391 ({v1.witnessLockBytes} B)
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "compare"}
              className={`seg-btn ${tab === "compare" ? "seg-active" : ""}`}
              onClick={() => setTab("compare")}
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

      {tab === "v2" && (
        <>
          <div className="metrics-grid">
            <div className="metric-box">
              <span className="metric-label">Grinding 计数器</span>
              <span className="metric-value num-tabular">ctr = {v2.ctr.toLocaleString()}</span>
            </div>
            <div className="metric-box">
              <span className="metric-label">常量和约束 SWN</span>
              <span className="metric-value num-tabular">{v2.constantSum} / 2040</span>
            </div>
            <div className="metric-box">
              <span className="metric-label">Witness 载荷</span>
              <span className="metric-value num-tabular">
                {v2.witnessLockBytes} B ({sighashMode === "partial" ? "Partial 0x01" : "All 0x00"})
              </span>
            </div>
            <div className="metric-box">
              <span className="metric-label">预估 SHA-256</span>
              <span className="metric-value num-tabular">{v2.estSha256Calls.toLocaleString()} 次</span>
            </div>
          </div>

          <div className="legend-row">
            <span className="legend-item">
              <span className="dot dot-sign" /> 签名推进步数 (0 → d)
            </span>
            <span className="legend-item">
              <span className="dot dot-recover" /> 链上恢复步数 (d → 255)
            </span>
          </div>

          <div className="chains-grid-c">
            {v2.digits.map((digit, idx) => {
              const pct = (digit / 255) * 100;
              return (
                <div
                  key={idx}
                  className="chain-cell-c"
                  title={`Chain #${idx}: byte ${digit} (0x${digit.toString(16).padStart(2, "0")}), VM recovers ${255 - digit} steps`}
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
                  <div className="chain-sub num-tabular">VM +{255 - digit} 步</div>
                </div>
              );
            })}
          </div>
        </>
      )}

      {tab === "v1" && (
        <>
          <div className="metrics-grid">
            <div className="metric-box">
              <span className="metric-label">签名步数 (0 → d)</span>
              <span className="metric-value num-tabular">{v1.signSteps} / 1005</span>
            </div>
            <div className="metric-box">
              <span className="metric-label">链上恢复步数 (d → 15)</span>
              <span className="metric-value num-tabular">{v1.recoverySteps} / 1005</span>
            </div>
            <div className="metric-box">
              <span className="metric-label">Winternitz Checksum</span>
              <span className="metric-value num-tabular">
                {v1.checksumValue} / 960 [{v1.checksumDigits.join(", ")}]
              </span>
            </div>
            <div className="metric-box">
              <span className="metric-label">预估 SHA-256</span>
              <span className="metric-value num-tabular">{v1.estSha256Calls.toLocaleString()} 次</span>
            </div>
          </div>

          <div className="legend-row">
            <span className="legend-item">
              <span className="dot dot-sign" /> 签名端步数 (d)
            </span>
            <span className="legend-item">
              <span className="dot dot-recover" /> 链上恢复步数 (15 − d)
            </span>
            <span className="legend-item">
              <span className="dot dot-csum" /> Checksum 校验链 (#64..#66)
            </span>
          </div>

          <div className="chains-grid">
            {v1.messageDigits.map((digit, idx) => (
              <div
                key={idx}
                className="chain-cell"
                title={`Message Chain #${idx}: sign ${digit} steps, VM recovers ${15 - digit} steps`}
              >
                <div className="chain-top">
                  <span>#{idx}</span>
                  <span className="num-tabular">{digit.toString(16).toUpperCase()}</span>
                </div>
                <div className="chain-bar">
                  <div className="chain-fill-sign" style={{ width: `${(digit / 15) * 100}%` }} />
                </div>
              </div>
            ))}
            {v1.checksumDigits.map((digit, idx) => (
              <div
                key={`c-${idx}`}
                className="chain-cell chain-cell-csum"
                title={`Checksum Chain #${64 + idx}: sign ${digit} steps, VM recovers ${15 - digit} steps`}
              >
                <div className="chain-top">
                  <span>C{idx}</span>
                  <span className="num-tabular">{digit.toString(16).toUpperCase()}</span>
                </div>
                <div className="chain-bar">
                  <div className="chain-fill-csum" style={{ width: `${(digit / 15) * 100}%` }} />
                </div>
              </div>
            ))}
          </div>
        </>
      )}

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
                {v2.witnessLockBytes.toLocaleString()} B (缩小 {(v1.witnessLockBytes / v2.witnessLockBytes).toFixed(2)}×)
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
