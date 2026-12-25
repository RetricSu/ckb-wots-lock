import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AlertTriangle, RefreshCw, Wifi } from "lucide-react";
import { TRANSLATIONS, type Locale } from "../i18n";
import type { GuardLanInfo } from "../mobileGuardProtocol";
import { CopyButton } from "./CopyButton";
import { QrCodeBox } from "./QrCodeBox";

interface GuardLanConnectBoxProps {
  locale: Locale;
  /** Compact layout used inside Guard QR dialogs. */
  compact?: boolean;
}

export function GuardLanConnectBox({ locale, compact = false }: GuardLanConnectBoxProps) {
  const t = TRANSLATIONS[locale];
  const [info, setInfo] = useState<GuardLanInfo | null>(null);
  const [url, setUrl] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);

  const loadInfo = useCallback(async (keepCurrentUrl: boolean) => {
    setLoading(true);
    try {
      let next: GuardLanInfo;
      if (!("__TAURI_INTERNALS__" in window)) {
        // Browser dev / preview mode: the page is already served over http(s).
        const loc = window.location;
        const previewUrl =
          loc.protocol === "http:" || loc.protocol === "https:"
            ? `${loc.origin}${loc.pathname}?mode=guard`
            : "";
        next = {
          running: Boolean(previewUrl),
          port: Number(loc.port) || 0,
          primaryUrl: previewUrl,
          candidateUrls: previewUrl ? [previewUrl] : [],
          error: previewUrl ? null : "Preview page URL unavailable",
        };
      } else {
        next = await invoke<GuardLanInfo>("get_guard_lan_info");
      }
      setInfo(next);
      setUrl((prev) => (keepCurrentUrl && prev ? prev : next.primaryUrl));
    } catch (err) {
      setInfo({
        running: false,
        port: 0,
        primaryUrl: "",
        candidateUrls: [],
        error: String(err instanceof Error ? err.message : err),
      });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadInfo(false);
  }, [loadInfo]);

  const placeholderUrl = info && info.port > 0
    ? `https://<LAN_IP>:${info.port}/?mode=guard`
    : "https://<LAN_IP>/?mode=guard";

  return (
    <div className={`lan-connect-box ${compact ? "lan-connect-compact" : ""}`} data-testid="guard-lan-connect">
      {!compact && (
        <div className="ok-account-line">
          <Wifi size={15} />
          <strong>{t.guard.lanConnectTitle}</strong>
          {info?.running && (
            <span className="ok-badge ok-badge-funded">HTTPS</span>
          )}
        </div>
      )}

      {compact && <p className="ok-row-sub" style={{ margin: 0 }}>{t.guard.lanCompactHint}</p>}

      <div className={compact ? "lan-connect-single" : "lan-connect-grid"}>
        {url ? (
          <div className="lan-qr-col">
            <QrCodeBox
              value={url}
              size={compact ? 156 : 188}
              label={t.guard.lanQrLabel}
              copyLabel={t.guard.copyUriBtn}
              copiedLabel={t.common.copied}
              errorTitle={t.guard.qrTooBigTitle}
              errorHint={t.guard.qrTooBigHint}
            />
            <span className="ok-badge ok-badge-muted" style={{ fontSize: 10.5 }}>
              {t.guard.lanEntryQrBadge}
            </span>
          </div>
        ) : (
          <div className="lan-qr-placeholder">
            <Wifi size={22} />
            <span>{t.guard.lanManualUrlHint}</span>
          </div>
        )}

        {!compact && (
          <ul className="companion-guide-steps">
            <li>{t.guard.lanStep1}</li>
            <li>{t.guard.lanStep2}</li>
            <li>{t.guard.lanStep3}</li>
          </ul>
        )}
      </div>

      {info && (!info.running || info.error) && (
        <div className="ok-warn-strip" role="status">
          <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 6 }} />
          <span>{info.error || t.guard.lanManualUrlHint}</span>
        </div>
      )}

      <div className="ok-setting-label">
        {!compact && <span>{t.guard.lanUrlLabel}</span>}
        <div className="companion-url-row">
          <input
            className="ok-input ok-input-sm mono"
            style={{ flex: 1, minWidth: compact ? 180 : 220, fontSize: 12 }}
            type="text"
            placeholder={placeholderUrl}
            value={url}
            onChange={(e) => setUrl(e.target.value.trim())}
            onFocus={(e) => e.currentTarget.select()}
          />
          {url && (
            <CopyButton
              value={url}
              label={t.guard.copyCompanionUrlBtn}
              copiedLabel={t.common.copied}
              compact
            />
          )}
          <button
            type="button"
            className="ok-btn ok-btn-sm ok-btn-secondary"
            onClick={() => void loadInfo(true)}
            disabled={loading}
            title={t.guard.lanRefreshBtn}
          >
            <RefreshCw size={12} />
            <span>{t.guard.lanRefreshBtn}</span>
          </button>
        </div>
      </div>

      {(info?.candidateUrls.length ?? 0) > 1 && (
        <div className="lan-candidate-chips">
          {info!.candidateUrls.map((candidate) => {
            let hostLabel = candidate;
            try {
              hostLabel = new URL(candidate).host;
            } catch {
              // keep raw candidate string
            }
            const active = url === candidate;
            return (
              <button
                key={candidate}
                type="button"
                className={`ok-btn ok-btn-sm ${active ? "ok-btn-secondary" : "ok-btn-ghost"}`}
                onClick={() => setUrl(candidate)}
                title={candidate}
              >
                {hostLabel}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}
