import { AlertCircle } from "lucide-react";

interface TableSkeletonProps {
  columns: number;
  rows?: number;
  label: string;
}

export function TableSkeleton({ columns, rows = 5, label }: TableSkeletonProps) {
  return (
    <div className="table-skeleton" aria-busy="true" aria-live="polite">
      <span className="sr-only">{label}</span>
      <div className="table-skeleton-head">
        {Array.from({ length: columns }, (_, i) => (
          <span key={`h-${i}`} className="skeleton-bar skeleton-bar-sm" />
        ))}
      </div>
      {Array.from({ length: rows }, (_, r) => (
        <div key={`r-${r}`} className="table-skeleton-row">
          {Array.from({ length: columns }, (_, c) => (
            <span
              key={`c-${c}`}
              className={`skeleton-bar ${c === 0 ? "skeleton-bar-lg" : "skeleton-bar-md"}`}
            />
          ))}
        </div>
      ))}
    </div>
  );
}

interface ErrorStateProps {
  title: string;
  message: string;
  onRetry?: () => void;
  retrying?: boolean;
}

export function ErrorState({ title, message, onRetry, retrying = false }: ErrorStateProps) {
  return (
    <div className="error-panel" role="alert">
      <AlertCircle size={18} />
      <div>
        <div className="error-panel-title">{title}</div>
        <p className="error-panel-desc">{message}</p>
      </div>
      {onRetry ? (
        <button type="button" className="btn btn-sm" onClick={onRetry} disabled={retrying}>
          {retrying ? "Retrying…" : "Try again"}
        </button>
      ) : null}
    </div>
  );
}
