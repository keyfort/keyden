import type { ReactNode } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { X } from "lucide-react";

interface SheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: string;
  actions?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
}

export function Sheet({
  open,
  onOpenChange,
  title,
  description,
  actions,
  footer,
  children,
}: SheetProps) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="drawer-backdrop" />
        <Dialog.Content
          className="drawer-panel"
          onOpenAutoFocus={(event) => {
            event.preventDefault();
            const close = (event.currentTarget as HTMLElement).querySelector<HTMLElement>(
              "[data-sheet-close]",
            );
            close?.focus();
          }}
        >
          <div className="drawer-header">
            <div style={{ minWidth: 0, flex: 1 }}>
              <Dialog.Title className="card-title">{title}</Dialog.Title>
              {description ? (
                <Dialog.Description className="card-desc">{description}</Dialog.Description>
              ) : (
                <Dialog.Description className="sr-only">{title}</Dialog.Description>
              )}
              {actions ? <div className="drawer-actions">{actions}</div> : null}
            </div>
            <Dialog.Close asChild>
              <button type="button" className="btn-icon" data-sheet-close="" aria-label="Close panel">
                <X size={16} />
              </button>
            </Dialog.Close>
          </div>
          <div className="drawer-body">{children}</div>
          {footer && <div className="drawer-footer">{footer}</div>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
