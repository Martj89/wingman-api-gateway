import { Loader2 } from "lucide-react";
import type { ReactNode } from "react";
import { Toaster } from "sonner";
import { cn } from "@/lib/cn";
import type { KeyStatus } from "@/lib/api";

// Toasts at the bottom right, styled as in wingman-chat (AppToaster).
export function AppToaster() {
  return (
    <Toaster
      theme="system"
      position="bottom-right"
      toastOptions={{
        classNames: {
          toast:
            "!bg-white/80 dark:!bg-neutral-900/80 !backdrop-blur-xl !border !border-white/40 dark:!border-neutral-700/60 !rounded-xl !shadow-lg !shadow-black/20 dark:!shadow-black/50 !text-neutral-900 dark:!text-neutral-100",
          description: "!text-neutral-500 dark:!text-neutral-400",
        },
      }}
    />
  );
}

/** Card for a page section (layout like the Insights panel, colors like wingman-chat). */
export function Panel({
  title,
  description,
  action,
  children,
  className,
}: {
  title?: string;
  description?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section
      className={cn(
        "rounded-2xl border border-neutral-200 bg-white/70 p-5 shadow-sm dark:border-neutral-800 dark:bg-neutral-900/60 sm:p-6",
        className,
      )}
    >
      {(title || action) && (
        <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            {title && <h2 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">{title}</h2>}
            {description && (
              <p className="mt-1 text-xs leading-relaxed text-neutral-500 dark:text-neutral-400">{description}</p>
            )}
          </div>
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

export function PageHeader({ title, description, action }: { title: string; description?: ReactNode; action?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold tracking-tight text-neutral-900 dark:text-neutral-100">{title}</h1>
        {description && <p className="mt-1 max-w-2xl text-sm text-neutral-500 dark:text-neutral-400">{description}</p>}
      </div>
      {action}
    </div>
  );
}

export function Loading() {
  return (
    <div className="flex items-center justify-center gap-2 py-12 text-sm text-neutral-400 dark:text-neutral-500">
      <Loader2 size={16} className="animate-spin" /> Wird geladen…
    </div>
  );
}

export function Empty({ icon, children }: { icon?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-12 text-center text-sm text-neutral-500 dark:text-neutral-400">
      {icon && <span className="text-neutral-300 dark:text-neutral-600">{icon}</span>}
      {children}
    </div>
  );
}

const STATUS: Record<KeyStatus | "blocked", { label: string; className: string }> = {
  active: {
    label: "Aktiv",
    className: "bg-emerald-500/10 text-emerald-700 ring-emerald-600/20 dark:text-emerald-400 dark:ring-emerald-400/20",
  },
  revoked: { label: "Widerrufen", className: "bg-red-500/10 text-red-700 ring-red-600/20 dark:text-red-400 dark:ring-red-400/20" },
  expired: {
    label: "Abgelaufen",
    className: "bg-amber-500/10 text-amber-700 ring-amber-600/20 dark:text-amber-400 dark:ring-amber-400/20",
  },
  blocked: { label: "Gesperrt", className: "bg-red-500/10 text-red-700 ring-red-600/20 dark:text-red-400 dark:ring-red-400/20" },
};

export function StatusBadge({ status }: { status: KeyStatus | "blocked" }) {
  const s = STATUS[status];
  return (
    <span className={cn("inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset", s.className)}>
      {s.label}
    </span>
  );
}

/** Table in the style of the Insights tables, with neutral colors. */
export function Table({ head, children }: { head: ReactNode[]; children: ReactNode }) {
  return (
    <div className="-mx-5 overflow-x-auto sm:-mx-6">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-neutral-200 dark:border-neutral-800">
            {head.map((h, i) => (
              <th
                key={i}
                className="whitespace-nowrap px-3 py-2 text-left text-xs font-medium uppercase tracking-wider text-neutral-500 first:pl-5 last:pr-5 sm:first:pl-6 sm:last:pr-6"
              >
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-neutral-100 dark:divide-neutral-800/60">{children}</tbody>
      </table>
    </div>
  );
}

export function Td({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <td
      className={cn(
        "px-3 py-3 align-middle tabular-nums text-neutral-700 first:pl-5 last:pr-5 dark:text-neutral-300 sm:first:pl-6 sm:last:pr-6",
        className,
      )}
    >
      {children}
    </td>
  );
}

export function Tr({ children, muted }: { children: ReactNode; muted?: boolean }) {
  return (
    <tr className={cn("transition-colors hover:bg-neutral-50 dark:hover:bg-neutral-800/30", muted && "opacity-60")}>
      {children}
    </tr>
  );
}
