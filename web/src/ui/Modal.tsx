import { Dialog, DialogPanel, DialogTitle } from "@headlessui/react";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

// Dialog in the style of wingman-chat's confirmation dialog (ConfirmHost).
export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  size = "md",
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  size?: "md" | "lg";
}) {
  return (
    <Dialog open={open} className="relative z-200" onClose={onClose}>
      <div className="fixed inset-0 bg-black/40 dark:bg-black/60" />
      <div className="fixed inset-0 overflow-y-auto">
        <div className="flex min-h-full items-center justify-center p-4">
          <DialogPanel
            className={cn(
              "w-full overflow-hidden rounded-2xl bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 shadow-xl",
              size === "lg" ? "max-w-xl" : "max-w-md",
            )}
          >
            <div className="px-6 pt-5 pb-4">
              <DialogTitle className="text-base font-semibold text-neutral-900 dark:text-neutral-100">{title}</DialogTitle>
              {description && (
                <div className="mt-2 text-sm text-neutral-500 dark:text-neutral-400 leading-relaxed">{description}</div>
              )}
              {children && <div className="mt-4">{children}</div>}
            </div>
            {footer && (
              <div className="flex justify-end gap-2 px-6 py-4 bg-neutral-50/60 dark:bg-neutral-900/40 border-t border-neutral-200 dark:border-neutral-800">
                {footer}
              </div>
            )}
          </DialogPanel>
        </div>
      </div>
    </Dialog>
  );
}
