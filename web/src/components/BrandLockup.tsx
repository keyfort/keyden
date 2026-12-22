import { KeydenMark } from "./KeydenMark";

type BrandLockupSize = "md" | "lg";

interface BrandLockupProps {
  size?: BrandLockupSize;
  subtitle?: string;
  inverted?: boolean;
}

export function BrandLockup({ size = "md", subtitle, inverted = false }: BrandLockupProps) {
  return (
    <span className={`brand-lockup brand-lockup-${size}${inverted ? " brand-lockup-inverted" : ""}`}>
      <span className="brand-mark" aria-hidden="true">
        <KeydenMark />
      </span>
      <span className="brand-copy">
        <span className="brand-title">Keyden</span>
        {subtitle ? <span className="brand-subtitle">{subtitle}</span> : null}
      </span>
    </span>
  );
}
