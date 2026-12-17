import { KeyRound, LogIn, ShieldAlert } from "lucide-react";
import { BUTTON_PRIMARY } from "@/ui/styles";

// Texts for the codes the server sends after a failed login.
const REASONS: Record<string, { title: string; text: string }> = {
  no_role: {
    title: "No access",
    text: "You don't have permission to use the Wingman API. Please contact an administrator.",
  },
  no_email: {
    title: "Email address missing",
    text: "Your account has no email address. It is needed to attribute your usage to you.",
  },
  email_unverified: {
    title: "Email address not verified",
    text: "Please verify your email address with the sign-in provider first, then sign in again.",
  },
  cancelled: { title: "Sign-in cancelled", text: "The sign-in was cancelled." },
  expired: { title: "Sign-in expired", text: "The sign-in took too long or was invalid. Please try again." },
  provider: { title: "Sign-in unavailable", text: "The sign-in provider is currently unreachable. Please try again later." },
};

const FALLBACK = { title: "That didn't work", text: "The sign-in could not be completed. Please try again." };

export function ErrorPage() {
  const code = new URLSearchParams(window.location.search).get("reason") ?? "";
  const r = REASONS[code] ?? FALLBACK;
  return (
    <div className="flex min-h-dvh items-center justify-center p-4">
      <div className="w-full max-w-md overflow-hidden rounded-2xl border border-neutral-200 bg-white shadow-xl dark:border-neutral-800 dark:bg-neutral-900">
        <div className="px-6 pt-6 pb-5">
          <div className="mb-4 flex items-center gap-2 text-sm font-semibold text-neutral-900 dark:text-neutral-100">
            <KeyRound size={18} /> Wingman <span className="font-normal text-neutral-500 dark:text-neutral-400">API keys</span>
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
            <LogIn size={16} /> Sign in again
          </a>
        </div>
      </div>
    </div>
  );
}
