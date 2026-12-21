import type { ReactNode } from "react";
import * as AlertDialogPrimitive from "@radix-ui/react-alert-dialog";

interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  icon?: ReactNode;
  confirmLabel: string;
  confirmTone?: "danger" | "primary";
  busy?: boolean;
  onConfirm: () => void;
  children?: ReactNode;
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  icon,
  confirmLabel,
  confirmTone = "primary",
  busy = false,
  onConfirm,
  children,
}: ConfirmDialogProps) {
  return (
    <AlertDialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <AlertDialogPrimitive.Portal>
        <AlertDialogPrimitive.Overlay className="modal-backdrop" />
        <AlertDialogPrimitive.Content className="modal-card">
          <div className="row-gap" style={{ gap: 10 }}>
            {icon}
            <AlertDialogPrimitive.Title className="card-title">{title}</AlertDialogPrimitive.Title>
          </div>
          <AlertDialogPrimitive.Description className="text-secondary" style={{ margin: 0, fontSize: 13 }}>
            {description}
          </AlertDialogPrimitive.Description>
          {children}
          <div className="modal-footer">
            <AlertDialogPrimitive.Cancel asChild>
              <button type="button" className="btn btn-sm" disabled={busy}>
                Cancel
              </button>
            </AlertDialogPrimitive.Cancel>
            <AlertDialogPrimitive.Action asChild>
              <button
                type="button"
                className={`btn btn-sm ${confirmTone === "danger" ? "btn-danger" : "btn-primary"}`}
                disabled={busy}
                onClick={(e) => {
                  e.preventDefault();
                  onConfirm();
                }}
              >
                {confirmLabel}
              </button>
            </AlertDialogPrimitive.Action>
          </div>
        </AlertDialogPrimitive.Content>
      </AlertDialogPrimitive.Portal>
    </AlertDialogPrimitive.Root>
  );
}
