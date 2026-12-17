import { KeyRound, LogOut, MessageSquare, ScrollText, ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
import { api, type Me } from "@/lib/api";
import { cn } from "@/lib/cn";
import { notify } from "@/lib/notify";
import { Link, usePath } from "@/lib/router";
import { Avatar } from "@/ui/Avatar";
import { DropdownMenu, DropdownMenuDivider, DropdownMenuItem, MenuButton } from "@/ui/DropdownMenu";

interface Page {
  to: string;
  label: string;
  icon: ReactNode;
  admin?: boolean;
}

const PAGES: Page[] = [
  { to: "/", label: "Meine Schlüssel", icon: <KeyRound size={16} /> },
  { to: "/verwaltung", label: "Verwaltung", icon: <ShieldCheck size={16} />, admin: true },
  { to: "/protokoll", label: "Protokoll", icon: <ScrollText size={16} />, admin: true },
];

// Top bar as in wingman-chat (AppLayout): glass bar, pill navigation in the
// middle, account menu on the right. On mobile the navigation sits at the bottom.
export function Shell({ me, children }: { me: Me; children: ReactNode }) {
  const path = usePath();
  const pages = PAGES.filter((p) => !p.admin || me.isAdmin);

  return (
    <div className="min-h-dvh">
      <nav className="sticky top-0 z-30 border-b border-neutral-200 bg-neutral-50/60 px-3 pt-[calc(var(--safe-top)+0.5rem)] pb-2 shadow-sm backdrop-blur-sm dark:border-neutral-800 dark:bg-neutral-950/80">
        <div className="flex items-center justify-between gap-3">
          <div className="flex flex-1 items-center">
            <Link to="/" className="flex items-center gap-2 rounded-lg px-2 py-1.5 text-neutral-900 dark:text-neutral-100">
              <KeyRound size={18} />
              <span className="text-sm font-semibold">Wingman</span>
              <span className="hidden text-sm text-neutral-500 sm:inline dark:text-neutral-400">API-Schlüssel</span>
            </Link>
          </div>

          {pages.length > 1 && (
            <div className="hidden items-center justify-center md:flex">
              <div className="relative flex items-center rounded-full border border-neutral-300/20 bg-neutral-200/30 p-1 shadow-sm backdrop-blur-sm dark:border-neutral-700/20 dark:bg-neutral-800/40">
                {pages.map((p) => (
                  <Link
                    key={p.to}
                    to={p.to}
                    aria-current={path === p.to ? "page" : undefined}
                    className={cn(
                      "relative isolate z-10 flex items-center gap-2 rounded-full px-3 py-1.5 text-sm font-medium transition-colors duration-200 ease-out",
                      path === p.to
                        ? "text-neutral-900 dark:text-neutral-100"
                        : "text-neutral-600 hover:text-neutral-800 dark:text-neutral-400 dark:hover:text-neutral-200",
                    )}
                  >
                    {path === p.to && (
                      <span
                        aria-hidden="true"
                        className="pointer-events-none absolute inset-0 -z-10 rounded-full bg-white shadow-sm dark:bg-neutral-950"
                      />
                    )}
                    {p.icon}
                    {p.label}
                  </Link>
                ))}
              </div>
            </div>
          )}

          <div className="flex flex-1 items-center justify-end">
            <AccountMenu me={me} />
          </div>
        </div>
      </nav>

      <main className="mx-auto w-full max-w-6xl px-4 pt-8 pb-[calc(var(--safe-bottom)+6rem)] sm:px-6 md:pb-16">{children}</main>

      {pages.length > 1 && (
        <div className="fixed inset-x-0 bottom-0 z-30 flex justify-center px-4 pb-[max(var(--safe-bottom),0.75rem)] md:hidden">
          <div className="glass flex items-center gap-1 rounded-full p-1">
            {pages.map((p) => (
              <Link
                key={p.to}
                to={p.to}
                aria-current={path === p.to ? "page" : undefined}
                className={cn(
                  "press flex items-center gap-1.5 rounded-full px-3.5 py-2 text-sm font-medium",
                  path === p.to
                    ? "bg-white text-neutral-900 shadow-sm dark:bg-neutral-800 dark:text-neutral-100"
                    : "text-neutral-600 dark:text-neutral-400",
                )}
              >
                {p.icon}
                <span className={path === p.to ? undefined : "sr-only"}>{p.label}</span>
              </Link>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// Account menu as in wingman-chat (AccountMenu).
function AccountMenu({ me }: { me: Me }) {
  const logout = async () => {
    try {
      const { redirect } = await api.logout();
      window.location.href = redirect;
    } catch (e) {
      notify.error("Abmelden fehlgeschlagen", e);
    }
  };

  return (
    <DropdownMenu
      anchor="bottom end"
      backdrop
      panelClassName="min-w-72"
      trigger={
        <MenuButton
          className="flex h-8 w-8 items-center justify-center rounded text-neutral-600 transition-colors hover:text-neutral-800 dark:text-neutral-400 dark:hover:text-neutral-200"
          aria-label="Kontomenü"
        >
          <Avatar name={me.name || me.email} className="bg-black text-white dark:bg-white dark:text-black" />
        </MenuButton>
      }
    >
      <div className="flex items-center gap-3 px-3 py-2">
        <Avatar name={me.name || me.email} className="bg-black text-white dark:bg-white dark:text-black" />
        <div className="min-w-0 flex-1">
          <div className="truncate text-sm font-medium text-neutral-900 dark:text-neutral-100">{me.name || me.email}</div>
          <div className="truncate text-xs text-neutral-500 dark:text-neutral-400">{me.email}</div>
        </div>
      </div>
      {me.isAdmin && (
        <div className="px-3 pb-2">
          <span className="inline-flex items-center gap-1 rounded-full bg-neutral-100 px-2 py-0.5 text-xs font-medium text-neutral-600 dark:bg-neutral-800 dark:text-neutral-300">
            <ShieldCheck size={12} /> Administrator
          </span>
        </div>
      )}
      <DropdownMenuDivider />
      {me.chatUrl && (
        <DropdownMenuItem
          icon={<MessageSquare size={18} className="mr-1" />}
          render={({ className, children }) => (
            <a href={me.chatUrl} className={className}>
              {children}
            </a>
          )}
        >
          Zu Wingman Chat
        </DropdownMenuItem>
      )}
      <DropdownMenuItem icon={<LogOut size={18} className="mr-1" />} onClick={logout}>
        Abmelden
      </DropdownMenuItem>
    </DropdownMenu>
  );
}
