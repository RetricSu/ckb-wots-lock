import { useCallback, useEffect, useRef, useState } from "react";
import { ShieldAlert } from "lucide-react";

interface HoldToSignButtonProps {
  onConfirm: () => void;
  disabled?: boolean;
  holdMs?: number;
  idleLabel?: string;
  holdingLabel?: string;
  testId?: string;
}

export function HoldToSignButton({
  onConfirm,
  disabled = false,
  holdMs = 1200,
  idleLabel = "Hold 1.2s to Sign Once",
  holdingLabel = "Keep holding to sign...",
  testId,
}: HoldToSignButtonProps) {
  const [holding, setHolding] = useState(false);
  const [progress, setProgress] = useState(0);
  const rafRef = useRef<number | null>(null);
  const startRef = useRef<number>(0);
  const firedRef = useRef(false);

  const cancelHold = useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    setHolding(false);
    setProgress(0);
  }, []);

  useEffect(() => cancelHold, [cancelHold]);

  useEffect(() => {
    if (disabled) cancelHold();
  }, [disabled, cancelHold]);

  const startHold = useCallback(() => {
    if (disabled || holding) return;
    firedRef.current = false;
    setHolding(true);
    startRef.current = performance.now();

    const tick = (now: number) => {
      const elapsed = now - startRef.current;
      const ratio = Math.min(1, elapsed / holdMs);
      setProgress(ratio);

      if (ratio >= 1 && !firedRef.current) {
        firedRef.current = true;
        cancelHold();
        onConfirm();
        return;
      }

      rafRef.current = requestAnimationFrame(tick);
    };

    rafRef.current = requestAnimationFrame(tick);
  }, [disabled, holding, holdMs, onConfirm, cancelHold]);

  const pct = Math.round(progress * 100);

  return (
    <button
      type="button"
      className="hold-btn"
      data-testid={testId}
      disabled={disabled}
      onPointerDown={startHold}
      onPointerUp={cancelHold}
      onPointerLeave={cancelHold}
      onPointerCancel={cancelHold}
      onKeyDown={(e) => {
        if ((e.key === " " || e.key === "Enter") && !e.repeat) {
          e.preventDefault();
          startHold();
        }
      }}
      onKeyUp={(e) => {
        if (e.key === " " || e.key === "Enter") {
          e.preventDefault();
          cancelHold();
        }
      }}
      aria-label={idleLabel}
    >
      <span
        className="hold-progress"
        style={{ transform: `scaleX(${progress})` }}
        aria-hidden="true"
      />
      <span className="hold-content">
        <ShieldAlert size={15} strokeWidth={2} />
        <span>{holding ? `${holdingLabel} (${pct}%)` : idleLabel}</span>
      </span>
    </button>
  );
}
