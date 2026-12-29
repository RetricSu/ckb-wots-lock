import { useEffect, useRef, useState, type ChangeEvent } from "react";
import { Clipboard, Image as ImageIcon, ScanLine } from "lucide-react";
import jsQR from "jsqr";
import type { Translations } from "../i18n";

export type InputMode = "home" | "camera" | "paste";
type Labels = Translations["mobile"];

interface ScannerProps {
  labels: Labels;
  mode: InputMode;
  paired: boolean;
  deviceName: string | null;
  onMode: (mode: InputMode) => void;
  onRead: (value: string) => Promise<void>;
  onError: (message: string) => void;
}

// An illustrative pattern, deliberately too simple to decode as a real QR.
function PairingIllustration() {
  return (
    <svg className="mg-illustration" viewBox="0 0 280 176" aria-hidden="true" fill="none">
      <defs>
        <linearGradient id="mg-screen" x2="0" y2="1">
          <stop stopColor="var(--mg-glint)" />
          <stop offset="1" stopColor="var(--surface)" />
        </linearGradient>
        <linearGradient id="mg-laser">
          <stop stopColor="var(--brand)" stopOpacity="0" />
          <stop offset=".25" stopColor="var(--brand)" />
          <stop offset=".75" stopColor="var(--brand)" />
          <stop offset="1" stopColor="var(--brand)" stopOpacity="0" />
        </linearGradient>
        <linearGradient id="mg-light" x2="0" y2="1">
          <stop stopColor="var(--brand)" stopOpacity="0" />
          <stop offset="1" stopColor="var(--brand)" stopOpacity=".19" />
        </linearGradient>
      </defs>
      <g stroke="var(--mg-line)" strokeWidth="1.5">
        <rect x="31" y="23" width="186" height="115" rx="10" fill="url(#mg-screen)" />
        <rect x="38" y="30" width="172" height="100" rx="4" fill="var(--bg)" strokeOpacity=".42" />
        <path d="M19 137h210v3q-2 7-14 7H33q-12 0-14-7Z" fill="url(#mg-screen)" />
        <path d="M102 137q1 5 6 5h32q5 0 6-5" />
      </g>
      <g transform="translate(97 53)" stroke="currentColor" strokeWidth="4" opacity=".86">
        <path d="M2 2h16v16H2zM36 2h16v16H36zM2 36h16v16H2z" />
        <path strokeWidth="5" d="M8 10h4m30 0h4M8 44h4M26 0v9m0 5v13h-9m-5 0H0m32 0h14v7h8M26 34v11h9v9m-11-2h4m7-20v7h11v8h8m-11 5h4" />
      </g>
      <g stroke="var(--brand)" strokeWidth="2.5" strokeLinecap="round">
        <path d="M84 52v-6q0-6 6-6h6m56 0h6q6 0 6 6v6m0 56v6q0 6-6 6h-6m-56 0h-6q-6 0-6-6v-6" />
        <path d="M238 32v12m-6-6h12M12 91v8m-4-4h8" strokeWidth="1.6" />
      </g>
      <path fill="url(#mg-light)" d="M79 45h90v40H79z" />
      <path stroke="url(#mg-laser)" strokeWidth="2" d="M55 85h137" />
      <g transform="rotate(9 211 109)">
        <rect x="179" y="55" width="64" height="110" rx="12" fill="var(--bg)" stroke="var(--mg-line)" strokeWidth="2" />
        <rect x="183" y="59" width="56" height="102" rx="9" fill="url(#mg-screen)" />
        <path d="M204 65h14m-16 90h18" stroke="var(--mg-line)" strokeWidth="3" strokeLinecap="round" />
        <path d="m211 88 17 7v12q0 16-17 24-17-8-17-24V95Z" fill="var(--brand-soft)" stroke="var(--brand)" strokeWidth="2.5" strokeLinejoin="round" />
        <path d="m203 109 6 6 10-12" stroke="var(--brand)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
      </g>
    </svg>
  );
}

function decodeImage(source: HTMLVideoElement | HTMLImageElement, canvas: HTMLCanvasElement) {
  const [width, height] = source instanceof HTMLVideoElement
    ? [source.videoWidth, source.videoHeight]
    : [source.naturalWidth, source.naturalHeight];
  const scale = Math.min(1, 2048 / Math.max(width, height));
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  if (!ctx) return;
  ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
  const pixels = ctx.getImageData(0, 0, canvas.width, canvas.height);
  return jsQR(pixels.data, pixels.width, pixels.height)?.data;
}

export function GuardScanner({ labels, mode, paired, deviceName, onMode, onRead, onError }: ScannerProps) {
  const [link, setLink] = useState("");
  const [reading, setReading] = useState(false);
  const videoRef = useRef<HTMLVideoElement>(null);
  const photoRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (mode !== "paste") setLink("");
    if (mode !== "camera") return;
    const video = videoRef.current!;
    const canvas = document.createElement("canvas");
    let stream: MediaStream | undefined;
    let frame = 0;
    let stopped = false;

    function stop() {
      stopped = true;
      cancelAnimationFrame(frame);
      stream?.getTracks().forEach(track => track.stop());
      video.srcObject = null;
    }

    function fail() {
      if (stopped) return;
      stop();
      onError(labels.cameraError);
    }

    function scan() {
      if (stopped) return;
      if (video.readyState >= video.HAVE_CURRENT_DATA && video.videoWidth && video.videoHeight) {
        try {
          const value = decodeImage(video, canvas);
          if (value) {
            // Release the camera even when the content isn't a valid Guard link.
            stop();
            void onRead(value);
            return;
          }
        } catch {
          fail();
          return;
        }
      }
      frame = requestAnimationFrame(scan);
    }

    async function start() {
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: { ideal: "environment" } },
          audio: false,
        });
        if (stopped) {
          stop(); // Permission arrived after Cancel.
          return;
        }
        stream.getVideoTracks()[0]?.addEventListener("ended", fail, { once: true });
        video.srcObject = stream;
        await video.play();
        if (!stopped) frame = requestAnimationFrame(scan);
      } catch {
        fail();
      }
    }

    function onVisibilityChange() {
      if (document.hidden && !stopped) {
        stop();
        onMode("home");
      }
    }

    void start();
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => {
      document.removeEventListener("visibilitychange", onVisibilityChange);
      stop();
    };
  }, [mode, labels, onMode, onRead, onError]);

  async function scanPhoto(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    setReading(true);
    const url = URL.createObjectURL(file);
    try {
      const image = new Image();
      image.src = url;
      await image.decode();
      const value = decodeImage(image, document.createElement("canvas"));
      if (value) await onRead(value);
      else onError(labels.noQrInPhoto);
    } catch {
      onError(labels.noQrInPhoto);
    } finally {
      URL.revokeObjectURL(url);
      setReading(false);
    }
  }

  if (mode === "camera") {
    return (
      <section className="mg-camera">
        <h1>{labels.cameraTitle}</h1>
        <div className="mg-viewfinder">
          <video ref={videoRef} playsInline muted />
          <ScanLine aria-hidden="true" strokeWidth={0.45} />
        </div>
        <button className="ok-btn ok-btn-secondary" onClick={() => onMode("home")}>
          {labels.stopCameraBtn}
        </button>
      </section>
    );
  }

  if (mode === "paste") {
    return (
      <form className="mg-paste" onSubmit={async e => {
        e.preventDefault();
        if (!link.trim() || reading) return;
        setReading(true);
        try {
          await onRead(link);
        } finally {
          setReading(false);
        }
      }}>
        <h1><label htmlFor="mg-link">{labels.pasteTitle}</label></h1>
        <textarea
          id="mg-link"
          autoFocus
          spellCheck={false}
          autoCapitalize="none"
          autoComplete="off"
          rows={4}
          placeholder={labels.pastePlaceholder}
          value={link}
          onChange={e => setLink(e.target.value)}
        />
        <button type="submit" className="ok-btn ok-btn-primary" disabled={!link.trim() || reading}>
          {labels.processUriBtn}
        </button>
        <button type="button" className="mg-link" onClick={() => onMode("home")}>{labels.cancelBtn}</button>
      </form>
    );
  }

  return (
    <section className="mg-home">
      <PairingIllustration />
      <h1>{paired ? labels.scannerTitle : labels.pairStartTitle}</h1>
      {paired ? (
        <p className="mg-device">
          <span>{labels.statusPaired}</span>
          <bdi>{deviceName}</bdi>
        </p>
      ) : (
        <p className="mg-instruction">{labels.unpairedHint}</p>
      )}
      <button type="button" className="ok-btn ok-btn-primary" disabled={reading}
        data-testid="guard-open-camera" onClick={() => onMode("camera")}>
        <ScanLine size={21} />
        {reading ? labels.readingPhoto : paired ? labels.startCameraBtn : labels.scanPairBtn}
      </button>
      <div className="mg-alternatives">
        <button type="button" className="mg-link" disabled={reading} onClick={() => photoRef.current?.click()}>
          <ImageIcon size={18} />{labels.scanPhotoBtn}
        </button>
        <input hidden ref={photoRef} type="file" accept="image/*" onChange={scanPhoto} />
        <button type="button" className="mg-link" disabled={reading}
          data-testid="guard-open-paste" onClick={() => onMode("paste")}>
          <Clipboard size={17} />{labels.pasteBtn}
        </button>
      </div>
    </section>
  );
}
