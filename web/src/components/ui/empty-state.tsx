import type { ReactNode } from "react";

interface EmptyStateProps {
  icon?: ReactNode;
  title: string;
  description?: string;
  action?: ReactNode;
}

export function EmptyState({ icon, title, description, action }: EmptyStateProps) {
  return (
    <div className="empty-panel" role="status">
      {icon ? <div className="empty-panel-icon">{icon}</div> : null}
      <div className="empty-panel-title">{title}</div>
      {description ? <p className="empty-panel-desc">{description}</p> : null}
      {action ? <div className="empty-panel-action">{action}</div> : null}
    </div>
  );
}
