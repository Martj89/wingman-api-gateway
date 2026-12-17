import { CopyCheck, Copy } from "lucide-react";
import { useState } from "react";
import { cn } from "@/lib/cn";
import { notify } from "@/lib/notify";

// Nach dem Vorbild von wingman-chat (shared/ui/CopyButton), nur für Klartext.
export function CopyButton({ text, label, className }: { text: string; label?: string; className?: string }) {
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      notify.error("Kopieren nicht möglich", "Der Browser hat den Zugriff auf die Zwischenablage blockiert.");
    }
  };

  if (label !== undefined) {
    return (
      <button
        type="button"
        onClick={copy}
        className={cn(
          "inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-medium text-neutral-700 hover:bg-neutral-100 dark:text-neutral-300 dark:hover:bg-neutral-800 transition-colors",
          className,
        )}
      >
        {copied ? <CopyCheck size={15} /> : <Copy size={15} />}
        {copied ? "Kopiert" : label}
      </button>
    );
  }

  return (
    <button
      type="button"
      onClick={copy}
      title="In die Zwischenablage kopieren"
      aria-label="In die Zwischenablage kopieren"
      className={cn(
        "p-2 -m-1 text-neutral-400 hover:text-neutral-600 dark:text-neutral-400 dark:hover:text-neutral-300 transition-colors opacity-60 hover:opacity-100",
        className,
      )}
    >
      {copied ? <CopyCheck className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
    </button>
  );
}
