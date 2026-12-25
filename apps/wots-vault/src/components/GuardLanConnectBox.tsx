import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AlertTriangle, ChevronDown, ChevronUp, RefreshCw, Wifi } from "lucide-react";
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
  const [open, setOpen] = useState<boolean>(false);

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
      if (next.error) setOpen(true);
      setUrl((prev) => (keepCurrentUrl && prev ? prev : next.primaryUrl));
    } catch (err) {
      setInfo({
        running: false,
        port: 0,
        primaryUrl: "",
        candidateUrls: [],
        error: String(err instanceof Error ? err.message : err),
      });
      setOpen(true);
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

  const manualAddressSection = (
    <details className="lan-manual-details">
      <summary>{t.guard.lanManualToggle}</summary>
      <div className="lan-manual-body">
        <div className="companion-url-row">
          <input
            className="ok-input ok-input-sm mono"
            style={{ flex: 1, minWidth: compact ? 160 : 200, fontSize: 12 }}
            type="text"
            aria-label={t.guard.lanUrlLabel}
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
    </details>
  );

  if (compact) {
    return (
      <div className="lan-connect-box lan-connect-compact" data-testid="guard-lan-connect">
        <p className="lan-compact-hint">{t.guard.lanCompactHint}</p>
        <div className="lan-connect-single">
          {url ? (
            <div className="lan-qr-col">
              <QrCodeBox
                value={url}
                size={164}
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
            <div className="lan-qr-placeholder">{t.guard.lanManualUrlHint}</div>
          )}
        </div>

        {info && (!info.running || info.error) && (
          <div className="ok-warn-strip" role="status">
            <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 6 }} />
            <span>{info.error || t.guard.lanManualUrlHint}</span>
          </div>
        )}

        {manualAddressSection}
      </div>
    );
  }

  return (
    <div className="lan-connect-wrap" data-testid="guard-lan-connect">
      <div className="lan-connect-summary-row">
        <div className="ok-account-line" style={{ flex: 1, minWidth: 0 }}>
          <Wifi size={15} />
          <strong>{t.guard.lanConnectTitle}</strong>
          {info?.running && <span className="ok-badge ok-badge-funded">HTTPS</span>}
        </div>
        <button
          type="button"
          className="ok-btn ok-btn-sm ok-btn-secondary"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
        >
          {open ? <ChevronUp size={13} /> : <ChevronDown size={13} />}
          <span>{open ? t.guard.lanHideEntryBtn : t.guard.lanOpenEntryBtn}</span>
        </button>
      </div>

      {info && (!info.running || info.error) && (
        <div className="ok-warn-strip" role="status">
          <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 6 }} />
          <span>{info.error || t.guard.lanManualUrlHint}</span>
        </div>
      )}

      {open && (
        <div className="lan-connect-body">
          <div className="lan-connect-grid">
            <div className="lan-qr-col">
              {url ? (
                <>
                  <QrCodeBox
                    value={url}
                    size={188}
                    label={t.guard.lanQrLabel}
                    copyLabel={t.guard.copyUriBtn}
                    copiedLabel={t.common.copied}
                    errorTitle={t.guard.qrTooBigTitle}
                    errorHint={t.guard.qrTooBigHint}
                  />
                  <span className="ok-badge ok-badge-muted" style={{ fontSize: 10.5 }}>
                    {t.guard.lanEntryQrBadge}
                  </span>
                </>
              ) : (
                <div className="lan-qr-placeholder">{t.guard.lanManualUrlHint}</div>
              )}
            </div>
            <ol className="guard-steps-list">
              <li>{t.guard.lanStep1}</li>
              <li>{t.guard.lanStep2}</li>
              <li>{t.guard.lanStep3}</li>
            </ol>
          </div>
          {manualAddressSection}
        </div>
      )}
    </div>
  );
}
