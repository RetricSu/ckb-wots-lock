import { useEffect, useState } from "react";
import { ArrowRight, Cpu, Lock, ShieldCheck } from "lucide-react";
import { TRANSLATIONS, type Locale } from "../i18n";
import type { DualChainInspection, SighashMode, VaultVariant } from "../types";

interface ChainInspectorProps {
  dual: DualChainInspection;
  activeVariant: VaultVariant;
  locale: Locale;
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
  locale,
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

  const t = TRANSLATIONS[locale].inspector;
  const { v1, v2 } = dual;
  const v2BarPct = Math.max(8, Math.round((v2.witnessLockBytes / v1.witnessLockBytes) * 100));
  const isPartial = sighashMode === "partial";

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
        ? t.microLabelV1Csum(activeV1Idx - v1.messageDigits.length, activeV1Idx)
        : t.microLabelV1Msg(activeV1Idx)
      : t.microLabelV2(activeV2Idx);

  return (
    <div className="inspector-root">
      {/* Top Mode Switcher */}
      <div className="inspector-header">
        <div className="inspector-title-wrap">
          <div className="inspector-icon-badge" aria-hidden="true">
            <Cpu size={15} strokeWidth={1.9} />
          </div>
          <div>
            <h3>{t.title}</h3>
            <p className="muted">
              {tab === "v2" && t.subtitleV2}
              {tab === "v1" && t.subtitleV1}
              {tab === "compare" && t.subtitleCompare}
            </p>
          </div>
        </div>

        <div className="badge-row">
          <div className="segmented" role="tablist" aria-label={t.tablistAria}>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "v2"}
              className={`seg-btn ${tab === "v2" ? "seg-active" : ""}`}
              onClick={() => handleTabSwitch("v2")}
            >
              {t.tabV2}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "v1"}
              className={`seg-btn ${tab === "v1" ? "seg-active" : ""}`}
              onClick={() => handleTabSwitch("v1")}
            >
              {t.tabV1}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "compare"}
              className={`seg-btn ${tab === "compare" ? "seg-active" : ""}`}
              onClick={() => handleTabSwitch("compare")}
            >
              {t.tabCompare}
            </button>
          </div>
          {actualCycles != null && (
            <span className="ok-badge ok-badge-funded num-tabular">
              {t.measuredCycles(actualCycles.toLocaleString())}
            </span>
          )}
        </div>
      </div>

      {/* ==================== v2 & v1 Visual Walkthrough ==================== */}
      {tab !== "compare" && (
        <>
          {/* Layer A: 4-Step End-to-End Pipeline */}
          <div className="wots-steps" aria-label={t.stepsAria}>
            <div className="wots-step">
              <div className="wots-step-head">
                <span className="wots-step-num">1</span>
                <strong>{t.step1Title}</strong>
              </div>
              <div className="wots-step-val mono num-tabular">
                {shortHex(tab === "v2" ? v2.messageDigestHex : v1.messageDigestHex, 10, 6)}
              </div>
              <span className="wots-step-sub">
                {isPartial ? t.step1SubPartial : t.step1SubAll}
              </span>
            </div>

            <div className="wots-step">
              <div className="wots-step-head">
                <span className="wots-step-num">2</span>
                <strong>
                  {tab === "v2"
                    ? t.step2TitleV2(v2.ctr.toLocaleString())
                    : t.step2TitleV1(v1.checksumValue)}
                </strong>
              </div>
              <div className="wots-step-val num-tabular">
                {tab === "v2" ? t.step2ValV2 : t.step2ValV1}
              </div>
              <span className="wots-step-sub">
                {tab === "v2" ? t.step2SubV2 : t.step2SubV1(v1.checksumValue)}
              </span>
            </div>

            <div className="wots-step">
              <div className="wots-step-head">
                <span className="wots-step-num">3</span>
                <strong>
                  {t.step3Title(tab === "v2" ? v2.witnessLockBytes : v1.witnessLockBytes)}
                </strong>
              </div>
              <div className="wots-step-val num-tabular">
                {tab === "v2" ? t.step3ValV2(isPartial) : t.step3ValV1(isPartial)}
              </div>
              <span className="wots-step-sub">{t.step3Sub}</span>
            </div>

            <div className="wots-step">
              <div className="wots-step-head">
                <span className="wots-step-num">4</span>
                <strong>{t.step4Title}</strong>
              </div>
              <div className="wots-step-val mono num-tabular">
                {t.step4Val(shortHex(lockArgsHex, 5, 5))}
              </div>
              <span className="wots-step-sub num-tabular">
                {t.step4Sub(
                  (tab === "v2" ? v2.recoverySteps : v1.recoverySteps).toLocaleString(),
                )}
              </span>
            </div>
          </div>

          {/* Layer B: Single-Chain Microscope */}
          <section className="microscope-card" aria-label={t.microAria}>
            <div className="microscope-head">
              <div className="micro-title-group">
                <span
                  className={`ok-badge ${microIsCsum ? "ok-badge-pending" : "ok-badge-funded"} num-tabular`}
                >
                  {microLabel}
                </span>
                <h4>{t.microTitle}</h4>
              </div>
              <span className="micro-step-summary num-tabular">
                {t.microStepSummary(microDigit, microMax)}
              </span>
            </div>

            <div className="micro-diagram">
              <div className="micro-endpoint">
                <span className="micro-node-tag">
                  <Lock size={11} />
                  <span>{t.skOrigin}</span>
                </span>
                <strong className="mono num-tabular">
                  sk[{tab === "v1" ? activeV1Idx : activeV2Idx}]
                </strong>
                <span className="micro-endpoint-sub">{t.skOriginSub}</span>
              </div>

              <div className="micro-middle">
                <div className="micro-labels num-tabular">
                  <span className={microIsCsum ? "micro-lbl-csum" : "micro-lbl-sign"}>
                    {t.walletHashProgress(microDigit)}
                  </span>
                  <span className="micro-lbl-recover">{t.vmRecoverProgress(microRecover)}</span>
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
                      {t.sigTag(tab === "v1" ? activeV1Idx : activeV2Idx, microDigit)}
                    </span>
                  </div>
                </div>

                <div className="micro-direction-hint">
                  <span>{t.directionHint}</span>
                </div>
              </div>

              <div className="micro-endpoint micro-endpoint-right">
                <span className="micro-node-tag">
                  <ShieldCheck size={11} />
                  <span>{t.pkTarget}</span>
                </span>
                <strong className="mono num-tabular">
                  pk[{tab === "v1" ? activeV1Idx : activeV2Idx}]
                </strong>
                <span className="micro-endpoint-sub">{t.pkTargetSub(microMax)}</span>
              </div>
            </div>

            <div className="micro-invariant">
              <ArrowRight size={14} className="micro-inv-icon" />
              <div>
                <strong>{t.whyNoForgeTitle}</strong>{" "}
                {tab === "v2" ? t.whyNoForgeV2 : t.whyNoForgeV1(v1.checksumValue)}
              </div>
            </div>
          </section>

          {/* Layer C: Interactive Chain Matrix */}
          <div className="chain-matrix-section">
            <div className="chain-matrix-head">
              <span className="chain-matrix-prompt">{t.matrixPrompt}</span>
              <div className="legend-row">
                <span className="legend-item">
                  <span className="dot dot-sign" /> {t.legendSign}
                </span>
                <span className="legend-item">
                  <span className="dot dot-recover" /> {t.legendRecover(microMax)}
                </span>
                {tab === "v1" && (
                  <span className="legend-item">
                    <span className="dot dot-csum" /> {t.legendCsum}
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
                      title={t.chainTooltipV2(idx, digit, 255 - digit)}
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
                      <div className="chain-sub num-tabular">{t.chainRecoverSub(255 - digit)}</div>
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
                      title={t.chainTooltipV1Msg(idx, digit, 15 - digit)}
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
                      title={t.chainTooltipV1Csum(idx, digit, 15 - digit)}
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
              <span className="size-label">{t.cmpV1Bar}</span>
              <div className="size-track">
                <div className="size-bar-v1" style={{ width: "100%" }} />
              </div>
              <span className="size-val num-tabular">
                {v1.witnessLockBytes.toLocaleString()} B
              </span>
            </div>
            <div className="size-row">
              <span className="size-label">{t.cmpV2Bar}</span>
              <div className="size-track">
                <div className="size-bar-v2" style={{ width: `${v2BarPct}%` }} />
              </div>
              <span className="size-val size-val-accent num-tabular">
                {v2.witnessLockBytes.toLocaleString()} B (
                {t.cmpSmaller((v1.witnessLockBytes / v2.witnessLockBytes).toFixed(2))})
              </span>
            </div>
          </div>

          <div className="compare-wrap">
            <table className="compare-table">
              <thead>
                <tr>
                  <th>{t.cmpColMetric}</th>
                  <th>{t.cmpColV1}</th>
                  <th>{t.cmpColV2}</th>
                  <th>{t.cmpColGain}</th>
                </tr>
              </thead>
              <tbody className="num-tabular">
                <tr>
                  <td>{t.cmpRowSize}</td>
                  <td>{t.cmpRowSizeV1(v1.witnessLockBytes.toLocaleString())}</td>
                  <td>{t.cmpRowSizeV2(v2.witnessLockBytes.toLocaleString())}</td>
                  <td className="delta-good">
                    {t.cmpSmaller((v1.witnessLockBytes / v2.witnessLockBytes).toFixed(2))}
                  </td>
                </tr>
                <tr>
                  <td>{t.cmpRowChains}</td>
                  <td>{t.cmpRowChainsV1}</td>
                  <td>{t.cmpRowChainsV2}</td>
                  <td className="delta-good">{t.cmpRowChainsGain}</td>
                </tr>
                <tr>
                  <td>{t.cmpRowGuard}</td>
                  <td>{t.cmpRowGuardV1}</td>
                  <td>{t.cmpRowGuardV2(v2.ctr)}</td>
                  <td className="delta-good">{t.cmpRowGuardGain}</td>
                </tr>
                <tr>
                  <td>{t.cmpRowHash}</td>
                  <td>{t.cmpRowHashV1}</td>
                  <td>{t.cmpRowHashV2}</td>
                  <td className="delta-good">{t.cmpRowHashGain}</td>
                </tr>
                <tr>
                  <td>{t.cmpRowSha}</td>
                  <td>{t.cmpRowShaCount(v1.estSha256Calls.toLocaleString())}</td>
                  <td>{t.cmpRowShaCount(v2.estSha256Calls.toLocaleString())}</td>
                  <td
                    className={
                      v2.estSha256Calls <= v1.estSha256Calls ? "delta-good" : "delta-neutral"
                    }
                  >
                    {v2.estSha256Calls <= v1.estSha256Calls
                      ? t.cmpRowShaLess(
                          (((v1.estSha256Calls - v2.estSha256Calls) / v1.estSha256Calls) * 100).toFixed(
                            1,
                          ),
                        )
                      : t.cmpRowShaMore((v2.estSha256Calls - v1.estSha256Calls).toLocaleString())}
                  </td>
                </tr>
                <tr>
                  <td>{t.cmpRowCycles}</td>
                  <td>14.6M ~ 18.9M</td>
                  <td>9.79M ~ 10.4M</td>
                  <td className="delta-good">{t.cmpRowCyclesGain}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
