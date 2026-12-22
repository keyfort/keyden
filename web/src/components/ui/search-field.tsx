import { Search, X } from "lucide-react";

interface SearchFieldProps {
  value: string;
  onChange: (value: string) => void;
  label: string;
  placeholder?: string;
  maxLength?: number;
}

export function SearchField({
  value,
  onChange,
  label,
  placeholder,
  maxLength,
}: SearchFieldProps) {
  return (
    <label className="search-field">
      <Search size={14} aria-hidden="true" />
      <input
        className="search-field-input"
        value={value}
        maxLength={maxLength}
        placeholder={placeholder}
        aria-label={label}
        onChange={(e) => onChange(e.target.value)}
      />
      {value ? (
        <button
          type="button"
          className="btn-icon search-field-clear"
          aria-label={`Clear ${label.toLowerCase()}`}
          onClick={() => onChange("")}
        >
          <X size={13} />
        </button>
      ) : null}
    </label>
  );
}
