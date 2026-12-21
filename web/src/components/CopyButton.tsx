import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { Tooltip } from "./ui/tooltip";

interface CopyButtonProps {
  value: string;
  label?: string;
}

export function CopyButton({ value, label = "Copy" }: CopyButtonProps) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard unavailable
    }
  }

  return (
    <Tooltip label={copied ? "Copied!" : label}>
      <button
        type="button"
        className="btn-icon"
        aria-label={label}
        onClick={(e) => {
          e.stopPropagation();
          void handleCopy();
        }}
      >
        {copied ? <Check size={13} color="var(--allow-fg)" /> : <Copy size={13} />}
      </button>
    </Tooltip>
  );
}
