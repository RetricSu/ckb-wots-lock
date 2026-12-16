import { useEffect, useState } from "react";
import { Check, Copy } from "lucide-react";

interface CopyButtonProps {
  value: string;
  label?: string;
  onCopied?: () => void;
  compact?: boolean;
}

export function CopyButton({
  value,
  label = "复制",
  onCopied,
  compact = false,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!copied) return;
    const id = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(id);
  }, [copied]);

  const handleCopy = () => {
    void navigator.clipboard?.writeText(value);
    setCopied(true);
    onCopied?.();
  };

  return (
    <button
      type="button"
      className={`copy-btn ${copied ? "copy-btn-done" : ""} ${compact ? "copy-btn-compact" : ""}`}
      onClick={handleCopy}
      title={copied ? "已复制" : label}
    >
      {copied ? <Check size={13} strokeWidth={2.2} /> : <Copy size={13} strokeWidth={1.9} />}
      <span>{copied ? "已复制" : label}</span>
    </button>
  );
}
