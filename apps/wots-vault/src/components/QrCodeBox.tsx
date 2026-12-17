import { useMemo } from "react";
import QRCode from "qrcode";

interface QrCodeBoxProps {
  value: string;
  size?: number;
  label?: string;
}

export function QrCodeBox({
  value,
  size = 176,
  label = "Vault Address QR Code",
}: QrCodeBoxProps) {
  const qr = useMemo(() => {
    const model = QRCode.create(value || "ckb", { errorCorrectionLevel: "M" });
    const count = model.modules.size;
    const data = model.modules.data;
    const segments: string[] = [];

    for (let r = 0; r < count; r++) {
      for (let c = 0; c < count; c++) {
        if (data[r * count + c]) {
          segments.push(`M${c},${r}h1v1h-1z`);
        }
      }
    }

    return {
      count,
      path: segments.join(""),
    };
  }, [value]);

  const quiet = 1;
  const viewSize = qr.count + quiet * 2;

  return (
    <div className="qr-frame" style={{ width: size, height: size }}>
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
