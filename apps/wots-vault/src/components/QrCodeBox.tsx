import { useMemo } from "react";
import { AlertTriangle } from "lucide-react";
import { buildQrSvgPath } from "../qrUtils";
import { CopyButton } from "./CopyButton";

interface QrCodeBoxProps {
  value: string;
  size?: number;
  label?: string;
  copyLabel?: string;
  copiedLabel?: string;
  errorTitle?: string;
  errorHint?: string;
}

export function QrCodeBox({
  value,
  size = 176,
  label = "Vault Address QR Code",
  copyLabel = "Copy URI",
  copiedLabel = "Copied",
  errorTitle = "QR code exceeds single-image capacity",
  errorHint = "Use Copy URI and paste it into Mobile Guard's manual URI box instead.",
}: QrCodeBoxProps) {
  const qr = useMemo(() => buildQrSvgPath(value), [value]);
  const quiet = 2;
  const viewSize = qr.ok ? qr.count + quiet * 2 : 0;

  if (!qr.ok) {
    return (
      <div
        className="qr-frame qr-frame-error"
        style={{ width: size, maxWidth: "100%", minHeight: Math.min(size, 240) }}
        role="alert"
      >
        <AlertTriangle size={24} />
        <strong>{errorTitle}</strong>
        <span className="qr-frame-error-hint">{errorHint}</span>
        <span className="qr-frame-error-detail mono">{qr.error}</span>
        <CopyButton
          value={value}
          label={copyLabel}
          copiedLabel={copiedLabel}
        />
      </div>
    );
  }

  return (
    <div
      className="qr-frame"
      style={{ width: size, maxWidth: "100%", aspectRatio: "1 / 1" }}
    >
      <svg
        width="100%"
        height="100%"
        viewBox={`-${quiet} -${quiet} ${viewSize} ${viewSize}`}
        role="img"
        aria-label={label}
        shapeRendering="crispEdges"
      >
        <path d={qr.path} fill="currentColor" />
      </svg>
    </div>
  );
}
