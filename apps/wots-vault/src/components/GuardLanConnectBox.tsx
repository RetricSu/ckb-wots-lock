import { useCallback, useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AlertTriangle, ChevronDown, ChevronUp, Play, RefreshCw, ShieldCheck, Square, Wifi } from "lucide-react";
import { TRANSLATIONS, type Locale } from "../i18n";
import type { GuardLanInfo } from "../mobileGuardProtocol";
import { CopyButton } from "./CopyButton";
import { QrCodeBox } from "./QrCodeBox";

type GuardLanInfoExt = GuardLanInfo & { certFingerprintSha256?: string | null };

interface GuardLanConnectBoxProps {
  locale: Locale;
  /** Compact layout used inside Guard QR dialogs. */
  compact?: boolean;
}

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function validateLanEntryUrl(raw: string): { valid: boolean; reason: string | null } {
  const trimmed = raw.trim();
  if (!trimmed) return { valid: false, reason: null };
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, reason: "Invalid URL format." };
  }
  if (parsed.protocol === "https:") {
    return { valid: true, reason: null };
  }
  if (parsed.protocol === "http:") {
    const host = parsed.hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host === "[::1]") {
      return { valid: true, reason: null };
    }
    return {
      valid: false,
      reason:
        "Plain http:// LAN URLs disable mobile camera, WebCrypto, and Web Locks. Use https:// (or localhost/127.0.0.1 for local dev).",
    };
  }
  return { valid: false, reason: "Only https:// URLs are supported for Mobile Guard." };
}

function truncateFp(fp: string): string {
  if (fp.length <= 20) return fp;
  return `${fp.slice(0, 12)}…${fp.slice(-8)}`;
}

export function GuardLanConnectBox({ locale, compact = false }: GuardLanConnectBoxProps) {
  const t = TRANSLATIONS[locale];
  const inTauri = isTauriRuntime();
  const [info, setInfo] = useState<GuardLanInfoExt | null>(null);
  const [url, setUrl] = useState<string>("");
  const [loading, setLoading] = useState<boolean>(false);
  const [toggling, setToggling] = useState<boolean>(false);
  const [open, setOpen] = useState<boolean>(false);

  const loadInfo = useCallback(async (keepCurrentUrl: boolean) => {
    setLoading(true);
    try {
      let next: GuardLanInfoExt;
      if (!inTauri) {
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
          certFingerprintSha256: null,
          error: previewUrl ? null : "Preview page URL unavailable",
        };
      } else {
        next = await invoke<GuardLanInfoExt>("get_guard_lan_info");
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
        certFingerprintSha256: null,
        error: String(err instanceof Error ? err.message : err),
      });
      setOpen(true);
    } finally {
      setLoading(false);
    }
  }, [inTauri]);

  useEffect(() => {
    void loadInfo(false);
  }, [loadInfo]);

  const handleStartServer = useCallback(async () => {
    if (!inTauri) return;
    setToggling(true);
    try {
      const next = await invoke<GuardLanInfoExt>("start_guard_lan_server");
      setInfo(next);
      setUrl(next.primaryUrl);
      setOpen(true);
    } catch (err) {
      setInfo((prev) => ({
        running: prev?.running ?? false,
        port: prev?.port ?? 0,
        primaryUrl: prev?.primaryUrl ?? "",
        candidateUrls: prev?.candidateUrls ?? [],
        certFingerprintSha256: prev?.certFingerprintSha256 ?? null,
        error: String(err instanceof Error ? err.message : err),
      }));
      setOpen(true);
    } finally {
      setToggling(false);
    }
  }, [inTauri]);

  const handleStopServer = useCallback(async () => {
    if (!inTauri) return;
    setToggling(true);
    try {
      const next = await invoke<GuardLanInfoExt>("stop_guard_lan_server");
      setInfo(next);
      setUrl("");
    } catch (err) {
      setInfo((prev) => ({
        running: prev?.running ?? false,
        port: prev?.port ?? 0,
        primaryUrl: prev?.primaryUrl ?? "",
        candidateUrls: prev?.candidateUrls ?? [],
        certFingerprintSha256: prev?.certFingerprintSha256 ?? null,
        error: String(err instanceof Error ? err.message : err),
      }));
    } finally {
      setToggling(false);
    }
  }, [inTauri]);

  const urlCheck = validateLanEntryUrl(url);
  const qrUrl = urlCheck.valid ? url.trim() : "";
  const certFp = info?.certFingerprintSha256 ?? null;

  const placeholderUrl =
    info && info.port > 0
      ? `https://<LAN_IP>:${info.port}/?mode=guard`
      : "https://<LAN_IP>/?mode=guard";

  const labels = {
    startBtn: locale === "zh" ? "启动本地局域网服务" : "Start Local LAN Server",
    stopBtn: locale === "zh" ? "停止局域网服务" : "Stop LAN Server",
    fpLabel: locale === "zh" ? "证书指纹 (SHA-256)" : "Cert Fingerprint (SHA-256)",
    selfSignedNote:
      locale === "zh"
        ? "本地自签名 TLS 证书：浏览器首次打开需手动信任；原生 Mobile Guard App 会自动校验 &fp= 指纹锁定。"
        : "Self-signed local TLS cert: mobile browsers prompt once to trust it; native Mobile Guard app pins the &fp= SHA-256 fingerprint automatically.",
  };

  const serverControlRow = inTauri ? (
    <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
      {!info?.running ? (
        <button
          type="button"
          className="ok-btn ok-btn-sm ok-btn-primary"
          onClick={() => void handleStartServer()}
          disabled={toggling || loading}
          data-testid="guard-lan-start-btn"
        >
          <Play size={12} />
          <span>{labels.startBtn}</span>
        </button>
      ) : (
        <button
          type="button"
          className="ok-btn ok-btn-sm ok-btn-secondary"
          onClick={() => void handleStopServer()}
          disabled={toggling || loading}
          data-testid="guard-lan-stop-btn"
        >
          <Square size={12} />
          <span>{labels.stopBtn}</span>
        </button>
      )}
    </div>
  ) : null;

  const certFpRow = certFp ? (
    <div
      style={{
        display: "flex",
        flexDirection: "column",
        gap: 4,
        fontSize: 11,
        opacity: 0.9,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
        <ShieldCheck size={12} />
        <span>{labels.fpLabel}:</span>
        <code className="mono" title={certFp}>
          {truncateFp(certFp)}
        </code>
        <CopyButton
          value={certFp}
          label={t.common.copy}
          copiedLabel={t.common.copied}
          compact
        />
      </div>
      <span className="ok-row-sub" style={{ fontSize: 10.5 }}>
        {labels.selfSignedNote}
      </span>
    </div>
  ) : null;

  const manualAddressSection = (
    <details className="lan-manual-details" open={Boolean(url && !urlCheck.valid)}>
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
        {url && !urlCheck.valid && urlCheck.reason && (
          <div className="ok-warn-strip" role="alert" data-testid="guard-lan-url-invalid">
            <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 6 }} />
            <span>{urlCheck.reason}</span>
          </div>
        )}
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
        {serverControlRow}
        <div className="lan-connect-single">
          {qrUrl ? (
            <div className="lan-qr-col">
              <QrCodeBox
                value={qrUrl}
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
            <div className="lan-qr-placeholder">
              {url && !urlCheck.valid && urlCheck.reason
                ? urlCheck.reason
                : !info?.running && inTauri
                  ? labels.startBtn
                  : t.guard.lanManualUrlHint}
            </div>
          )}
        </div>

        {certFpRow}

        {info?.error && (
          <div className="ok-warn-strip" role="status">
            <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 6 }} />
            <span>{info.error}</span>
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
        {serverControlRow}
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

      {info?.error && (
        <div className="ok-warn-strip" role="status">
          <AlertTriangle size={13} style={{ verticalAlign: "middle", marginRight: 6 }} />
          <span>{info.error}</span>
        </div>
      )}

      {open && (
        <div className="lan-connect-body">
          <div className="lan-connect-grid">
            <div className="lan-qr-col">
              {qrUrl ? (
                <>
                  <QrCodeBox
                    value={qrUrl}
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
                <div className="lan-qr-placeholder">
                  {url && !urlCheck.valid && urlCheck.reason
                    ? urlCheck.reason
                    : !info?.running && inTauri
                      ? labels.startBtn
                      : t.guard.lanManualUrlHint}
                </div>
              )}
            </div>
            <ol className="guard-steps-list">
              <li>{t.guard.lanStep1}</li>
              <li>{t.guard.lanStep2}</li>
              <li>{t.guard.lanStep3}</li>
            </ol>
          </div>
          {certFpRow}
          {manualAddressSection}
        </div>
      )}
    </div>
  );
}
