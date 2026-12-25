import QRCode from "qrcode";

export type QrSvgBuildResult =
  | { ok: true; count: number; path: string; version: number }
  | { ok: false; error: string };

/**
 * Builds SVG path data for a QR code at EC level "M" without ever throwing.
 * Oversized or otherwise unencodable strings return `{ ok: false, error }` so
 * callers can render a fallback card with a manual "Copy URI" action instead of
 * crashing the React tree.
 */
export function buildQrSvgPath(value: string): QrSvgBuildResult {
  try {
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

    return { ok: true, count, path: segments.join(""), version: (count - 17) / 4 };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}
