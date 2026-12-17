// Klassen aus wingman-chat (ConfirmHost, SettingsDrawer, actionButton), an
// einer Stelle gesammelt, damit alle Knöpfe und Felder gleich aussehen.

export const BUTTON_PRIMARY =
  "inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-sm font-medium text-white bg-neutral-900 hover:bg-neutral-700 dark:bg-neutral-100 dark:text-neutral-900 dark:hover:bg-neutral-300 transition-colors disabled:opacity-50 disabled:pointer-events-none";

export const BUTTON_SECONDARY =
  "inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-sm font-medium text-neutral-700 dark:text-neutral-300 hover:bg-neutral-100 dark:hover:bg-neutral-800 transition-colors disabled:opacity-50 disabled:pointer-events-none";

export const BUTTON_DANGER =
  "inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg text-sm font-medium text-white bg-red-600 hover:bg-red-700 transition-colors disabled:opacity-50 disabled:pointer-events-none";

export const INPUT =
  "w-full px-3 py-2.5 text-sm rounded-lg bg-white/50 dark:bg-neutral-800/50 border border-neutral-300/50 dark:border-neutral-700/50 focus:ring-2 focus:ring-neutral-500/60 focus:border-transparent text-neutral-900 dark:text-neutral-100 placeholder:text-neutral-400 dark:placeholder:text-neutral-500 backdrop-blur-sm transition-colors outline-none";

export const LABEL = "mb-1.5 block text-xs font-medium text-neutral-500 dark:text-neutral-400";

/** Runder Icon-Knopf, z. B. für Zeilenmenüs. */
export const ICON_BUTTON =
  "flex size-8 items-center justify-center rounded-lg text-neutral-500 hover:bg-neutral-100 hover:text-neutral-800 dark:text-neutral-400 dark:hover:bg-neutral-800 dark:hover:text-neutral-200 transition-colors data-open:bg-neutral-100 dark:data-open:bg-neutral-800";
