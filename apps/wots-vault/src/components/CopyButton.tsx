import { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";

interface CopyButtonProps {
  value: string;
  label?: string;
  copiedLabel?: string;
  failedLabel?: string;
  onCopied?: () => void;
  compact?: boolean;
}

export function CopyButton({
  value,
  label = "Copy",
  copiedLabel = "Copied",
  failedLabel,
  onCopied,
  compact = false,
}: CopyButtonProps) {
  const [status, setStatus] = useState<"idle" | "copied" | "failed">("idle");
  const copied = status === "copied";
  const text = copied ? copiedLabel : status === "failed" ? failedLabel ?? label : label;

  useEffect(() => {
    if (status === "idle") return;
    const id = setTimeout(() => setStatus("idle"), status === "failed" ? 3500 : 1500);
    return () => clearTimeout(id);
  }, [status]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      setStatus("failed");
      return;
    }
    setStatus("copied");
    onCopied?.();
  };

  return (
    <button
      type="button"
      className={`copy-btn ${copied ? "copy-btn-done" : ""} ${compact ? "copy-btn-compact" : ""}`}
      onClick={handleCopy}
      title={text}
    >
      {copied ? <Check size={13} strokeWidth={2.2} /> : <Copy size={13} strokeWidth={1.9} />}
      <span aria-live="polite">{text}</span>
    </button>
  );
}
