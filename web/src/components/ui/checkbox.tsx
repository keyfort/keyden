import * as CheckboxPrimitive from "@radix-ui/react-checkbox";
import { Check } from "lucide-react";

interface CheckboxFieldProps {
  id: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  label: string;
  description?: string;
  disabled?: boolean;
}

export function CheckboxField({
  id,
  checked,
  onCheckedChange,
  label,
  description,
  disabled,
}: CheckboxFieldProps) {
  return (
    <label htmlFor={id} className={`checkbox-row ${disabled ? "is-disabled" : ""}`}>
      <CheckboxPrimitive.Root
        id={id}
        className="checkbox-root"
        checked={checked}
        disabled={disabled}
        onCheckedChange={(state) => onCheckedChange(state === true)}
      >
        <CheckboxPrimitive.Indicator className="checkbox-indicator">
          <Check size={12} strokeWidth={2.5} />
        </CheckboxPrimitive.Indicator>
      </CheckboxPrimitive.Root>
      <span className="checkbox-copy">
        <span className="checkbox-label">{label}</span>
        {description && <span className="checkbox-desc">{description}</span>}
      </span>
    </label>
  );
}
