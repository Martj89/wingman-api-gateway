import { KeyRound, LogIn, ShieldAlert } from "lucide-react";
import { BUTTON_PRIMARY } from "@/ui/styles";

// Texte zu den Codes, die der Server nach einer gescheiterten Anmeldung schickt.
const REASONS: Record<string, { title: string; text: string }> = {
  keine_rolle: {
    title: "Kein Zugriff",
    text: "Dir fehlt die Berechtigung für die Wingman-API. Bitte wende dich an einen Administrator.",
  },
  keine_email: {
    title: "E-Mail-Adresse fehlt",
    text: "Dein Konto hat keine E-Mail-Adresse. Sie wird gebraucht, um dir die Nutzung zuzuordnen.",
  },
  email_unbestaetigt: {
    title: "E-Mail-Adresse nicht bestätigt",
    text: "Bitte bestätige zuerst deine E-Mail-Adresse beim Anmeldedienst und melde dich dann erneut an.",
  },
  abgebrochen: { title: "Anmeldung abgebrochen", text: "Die Anmeldung wurde abgebrochen." },
  abgelaufen: { title: "Anmeldung abgelaufen", text: "Die Anmeldung hat zu lange gedauert oder war ungültig. Bitte versuche es erneut." },
  keycloak: { title: "Anmeldung nicht erreichbar", text: "Der Anmeldedienst ist gerade nicht erreichbar. Bitte versuche es später erneut." },
};

const FALLBACK = { title: "Das hat nicht geklappt", text: "Die Anmeldung konnte nicht abgeschlossen werden. Bitte versuche es erneut." };

export function ErrorPage() {
  const code = new URLSearchParams(window.location.search).get("grund") ?? "";
  const r = REASONS[code] ?? FALLBACK;
  return (
    <div className="flex min-h-dvh items-center justify-center p-4">
      <div className="w-full max-w-md overflow-hidden rounded-2xl border border-neutral-200 bg-white shadow-xl dark:border-neutral-800 dark:bg-neutral-900">
        <div className="px-6 pt-6 pb-5">
          <div className="mb-4 flex items-center gap-2 text-sm font-semibold text-neutral-900 dark:text-neutral-100">
            <KeyRound size={18} /> Wingman <span className="font-normal text-neutral-500 dark:text-neutral-400">API-Schlüssel</span>
          </div>
          <div className="flex items-start gap-3">
            <ShieldAlert size={20} className="mt-0.5 shrink-0 text-red-600 dark:text-red-400" />
            <div>
              <h1 className="text-base font-semibold text-neutral-900 dark:text-neutral-100">{r.title}</h1>
              <p className="mt-2 text-sm leading-relaxed text-neutral-500 dark:text-neutral-400">{r.text}</p>
            </div>
          </div>
        </div>
        <div className="flex justify-end gap-2 border-t border-neutral-200 bg-neutral-50/60 px-6 py-4 dark:border-neutral-800 dark:bg-neutral-900/40">
          <a href="/login" className={BUTTON_PRIMARY}>
            <LogIn size={16} /> Neu anmelden
          </a>
        </div>
      </div>
    </div>
  );
}
