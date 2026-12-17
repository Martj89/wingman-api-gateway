const dateFmt = new Intl.DateTimeFormat("de-DE", { day: "2-digit", month: "2-digit", year: "numeric" });
const dateTimeFmt = new Intl.DateTimeFormat("de-DE", {
  day: "2-digit",
  month: "2-digit",
  year: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});
const relFmt = new Intl.RelativeTimeFormat("de-DE", { numeric: "auto" });

export function formatDate(iso: string | null, empty = "–"): string {
  return iso ? dateFmt.format(new Date(iso)) : empty;
}

export function formatDateTime(iso: string | null, empty = "–"): string {
  return iso ? dateTimeFmt.format(new Date(iso)) : empty;
}

/** "vor 5 Minuten", "gestern" … for recent times, otherwise the date. */
export function formatRelative(iso: string | null, empty = "nie"): string {
  if (!iso) return empty;
  const diff = (new Date(iso).getTime() - Date.now()) / 1000;
  const abs = Math.abs(diff);
  if (abs < 60) return "gerade eben";
  if (abs < 3600) return relFmt.format(Math.round(diff / 60), "minute");
  if (abs < 86400) return relFmt.format(Math.round(diff / 3600), "hour");
  if (abs < 7 * 86400) return relFmt.format(Math.round(diff / 86400), "day");
  return formatDate(iso);
}

export function daysLabel(days: number): string {
  if (days === 0) return "Unbegrenzt";
  if (days === 1) return "1 Tag";
  if (days === 365) return "1 Jahr";
  return `${days} Tage`;
}
