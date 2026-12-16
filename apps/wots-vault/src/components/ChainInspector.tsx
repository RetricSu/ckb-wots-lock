import type { ChainInspection } from "../types";

interface ChainInspectorProps {
  inspection: ChainInspection;
  actualCycles?: number | null;
}

export function ChainInspector({ inspection, actualCycles }: ChainInspectorProps) {
  return (
    <div className="inspector-card">
      <div className="inspector-header">
        <div>
          <h3>WOTS+ 哈希链原理透视（RFC 8391 Inspect）</h3>
          <p className="muted">
            每个 nibble d ∈ [0, 15] 代表私钥端前进 d 步生成签名；链上 CKB-VM 补跑剩余 15 − d
            步恢复公钥并通过 L-tree 压成 32B 根哈希。
          </p>
        </div>
        <div className="badge-row">
          <span className="pill">Witness: {inspection.witnessLockBytes} B</span>
          <span className="pill">Sig: {inspection.sigBytes} B</span>
          {actualCycles != null && (
            <span className="pill pill-accent">
              实测 Cycles: {actualCycles.toLocaleString()}
            </span>
          )}
        </div>
      </div>

      <div className="metrics-grid">
        <div className="metric-box">
          <span className="metric-label">签名步数 (0 → d)</span>
          <span className="metric-value">{inspection.signSteps} / 1005</span>
        </div>
        <div className="metric-box">
          <span className="metric-label">链上恢复步数 (d → 15)</span>
          <span className="metric-value">{inspection.recoverySteps} / 1005</span>
        </div>
        <div className="metric-box">
          <span className="metric-label">Winternitz Checksum</span>
          <span className="metric-value">
            {inspection.checksumValue} / 960 [{inspection.checksumDigits.join(", ")}]
          </span>
        </div>
        <div className="metric-box">
          <span className="metric-label">链上预估 SHA-256 次数</span>
          <span className="metric-value">{inspection.estSha256Calls.toLocaleString()}</span>
        </div>
      </div>

      <div className="legend-row">
        <span className="legend-item">
          <span className="dot dot-sign" /> 签名端步数 (d)
        </span>
        <span className="legend-item">
          <span className="dot dot-recover" /> 链上 CKB-VM 恢复步数 (15 − d)
        </span>
        <span className="legend-item">
          <span className="dot dot-csum" /> Checksum 校验链 (链 #64..#66)
        </span>
      </div>

      <div className="chains-grid">
        {inspection.messageDigits.map((digit, idx) => (
          <div
            key={idx}
            className="chain-cell"
            title={`Message Chain #${idx}: sign ${digit} steps, VM recovers ${15 - digit} steps`}
          >
            <div className="chain-top">
              <span>#{idx}</span>
              <span>{digit.toString(16).toUpperCase()}</span>
            </div>
            <div className="chain-bar">
              <div
                className="chain-fill-sign"
                style={{ width: `${(digit / 15) * 100}%` }}
              />
            </div>
          </div>
        ))}
        {inspection.checksumDigits.map((digit, idx) => (
          <div
            key={`c-${idx}`}
            className="chain-cell chain-cell-csum"
            title={`Checksum Chain #${64 + idx}: sign ${digit} steps, VM recovers ${15 - digit} steps`}
          >
            <div className="chain-top">
              <span>C{idx}</span>
              <span>{digit.toString(16).toUpperCase()}</span>
            </div>
            <div className="chain-bar">
              <div
                className="chain-fill-csum"
                style={{ width: `${(digit / 15) * 100}%` }}
              />
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
