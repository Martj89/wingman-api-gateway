import { Ban, KeyRound, MoreHorizontal, Plus, Terminal, Trash2, TriangleAlert } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, type ApiKey, type Me } from "@/lib/api";
import { confirm } from "@/lib/confirm";
import { daysLabel, formatDate, formatRelative } from "@/lib/format";
import { notify } from "@/lib/notify";
import { Empty, Loading, PageHeader, Panel, StatusBadge, Table, Td, Tr } from "@/ui/common";
import { CopyButton } from "@/ui/CopyButton";
import { DropdownMenu, DropdownMenuItem, MenuButton } from "@/ui/DropdownMenu";
import { Modal } from "@/ui/Modal";
import { SelectMenu } from "@/ui/SelectMenu";
import { BUTTON_PRIMARY, BUTTON_SECONDARY, ICON_BUTTON, INPUT, LABEL } from "@/ui/styles";

export function KeysPage({ me }: { me: Me }) {
  const [keys, setKeys] = useState<ApiKey[] | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [created, setCreated] = useState<{ key: ApiKey; secret: string } | null>(null);

  const load = useCallback(() => {
    api.keys().then(setKeys, (e) => notify.error("Schlüssel konnten nicht geladen werden", e));
  }, []);
  useEffect(load, [load]);

  const active = keys?.filter((k) => k.status === "active").length ?? 0;
  const canCreate = me.canUse && !me.disabled;

  return (
    <>
      <PageHeader
        title="Meine API-Schlüssel"
        description="Mit einem API-Schlüssel nutzt du die Wingman-Modelle aus Programmen wie opencode. Alle Anfragen werden dir zugeordnet und erscheinen in Wingman Insights."
        action={
          canCreate && (
            <button type="button" className={BUTTON_PRIMARY} onClick={() => setCreateOpen(true)} disabled={active >= me.maxKeys}>
              <Plus size={16} /> Neuer Schlüssel
            </button>
          )
        }
      />

      {me.disabled && (
        <Notice>
          Dein Zugang ist gesperrt{me.disabledReason ? ` (${me.disabledReason})` : ""}. Deine Schlüssel funktionieren derzeit nicht.
        </Notice>
      )}
      {!me.canUse && !me.disabled && (
        <Notice>Du kannst keine eigenen Schlüssel erstellen, weil dir die Rolle {me.accessRole} fehlt.</Notice>
      )}

      <div className="space-y-6">
        <Panel
          title="Deine Schlüssel"
          description={
            canCreate
              ? `${active} von ${me.maxKeys} aktiven Schlüsseln. Erstelle für jedes Gerät oder Programm einen eigenen, dann kannst du ihn einzeln widerrufen.`
              : undefined
          }
        >
          {keys === null ? (
            <Loading />
          ) : keys.length === 0 ? (
            <Empty icon={<KeyRound size={28} />}>
              <span>Du hast noch keine Schlüssel.</span>
              {canCreate && (
                <button type="button" className={`${BUTTON_SECONDARY} mt-1`} onClick={() => setCreateOpen(true)}>
                  <Plus size={16} /> Ersten Schlüssel erstellen
                </button>
              )}
            </Empty>
          ) : (
            <Table head={["Name", "Schlüssel", "Erstellt", "Gültig bis", "Zuletzt benutzt", "Status", ""]}>
              {keys.map((k) => (
                <Tr key={k.id} muted={k.status !== "active"}>
                  <Td className="font-medium text-neutral-900 dark:text-neutral-100">{k.name}</Td>
                  <Td>
                    <code className="rounded-md bg-neutral-100 px-1.5 py-0.5 font-mono text-xs text-neutral-600 dark:bg-neutral-800 dark:text-neutral-300">
                      {k.prefix}…
                    </code>
                  </Td>
                  <Td className="whitespace-nowrap">{formatDate(k.createdAt)}</Td>
                  <Td className="whitespace-nowrap">{formatDate(k.expiresAt, "unbegrenzt")}</Td>
                  <Td className="whitespace-nowrap">{formatRelative(k.lastUsedAt)}</Td>
                  <Td>
                    <StatusBadge status={k.status} />
                  </Td>
                  <Td className="w-10 text-right">
                    <KeyActions apiKey={k} onChanged={load} />
                  </Td>
                </Tr>
              ))}
            </Table>
          )}
        </Panel>

        <UsagePanel me={me} />
      </div>

      <CreateKeyDialog
        me={me}
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        onCreated={(result) => {
          setCreateOpen(false);
          setCreated(result);
          load();
        }}
      />
      <SecretDialog result={created} me={me} onClose={() => setCreated(null)} />
    </>
  );
}

function Notice({ children }: { children: React.ReactNode }) {
  return (
    <div className="mb-6 flex items-start gap-3 rounded-2xl border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
      <TriangleAlert size={18} className="mt-0.5 shrink-0" />
      <span>{children}</span>
    </div>
  );
}

function KeyActions({ apiKey, onChanged }: { apiKey: ApiKey; onChanged: () => void }) {
  const revoke = async () => {
    const ok = await confirm({
      title: `„${apiKey.name}“ widerrufen?`,
      message: "Programme, die diesen Schlüssel nutzen, verlieren sofort den Zugriff. Der Schlüssel bleibt in der Liste sichtbar.",
      confirmLabel: "Widerrufen",
      danger: true,
    });
    if (!ok) return;
    try {
      await api.revokeKey(apiKey.id);
      notify.success("Schlüssel widerrufen", apiKey.name);
      onChanged();
    } catch (e) {
      notify.error("Widerrufen fehlgeschlagen", e);
    }
  };
  const remove = async () => {
    const ok = await confirm({
      title: `„${apiKey.name}“ löschen?`,
      message:
        apiKey.status === "active"
          ? "Der Schlüssel wird endgültig entfernt. Programme, die ihn nutzen, verlieren sofort den Zugriff."
          : "Der Schlüssel wird endgültig aus der Liste entfernt.",
      confirmLabel: "Löschen",
      danger: true,
    });
    if (!ok) return;
    try {
      await api.deleteKey(apiKey.id);
      notify.success("Schlüssel gelöscht", apiKey.name);
      onChanged();
    } catch (e) {
      notify.error("Löschen fehlgeschlagen", e);
    }
  };

  return (
    <DropdownMenu
      anchor="bottom end"
      panelClassName="min-w-48"
      trigger={
        <MenuButton className={ICON_BUTTON} aria-label={`Aktionen für ${apiKey.name}`}>
          <MoreHorizontal size={18} />
        </MenuButton>
      }
    >
      {apiKey.status === "active" && (
        <DropdownMenuItem icon={<Ban size={16} />} onClick={revoke}>
          Widerrufen
        </DropdownMenuItem>
      )}
      <DropdownMenuItem icon={<Trash2 size={16} />} destructive onClick={remove}>
        Löschen
      </DropdownMenuItem>
    </DropdownMenu>
  );
}

function CreateKeyDialog({
  me,
  open,
  onClose,
  onCreated,
}: {
  me: Me;
  open: boolean;
  onClose: () => void;
  onCreated: (r: { key: ApiKey; secret: string }) => void;
}) {
  const [name, setName] = useState("");
  const [days, setDays] = useState(String(me.defaultDays));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (open) {
      setName("");
      setDays(String(me.defaultDays));
      setError("");
    }
  }, [open, me.defaultDays]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      onCreated(await api.createKey(name.trim(), Number(days)));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Neuer API-Schlüssel"
      description="Gib dem Schlüssel einen Namen, an dem du später erkennst, wo er benutzt wird."
    >
      <form onSubmit={submit} className="space-y-4">
        <div>
          <label htmlFor="key-name" className={LABEL}>
            Name
          </label>
          <input
            id="key-name"
            className={INPUT}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="z. B. opencode MacBook"
            maxLength={80}
            autoComplete="off"
            autoFocus
            required
          />
        </div>
        <SelectMenu
          label="Gültig für"
          value={days}
          onChange={setDays}
          options={me.dayOptions.map((d) => ({ value: String(d), label: daysLabel(d) }))}
          hint="Danach funktioniert der Schlüssel nicht mehr und du erstellst einen neuen."
        />
        {error && <p className="text-sm text-red-600 dark:text-red-400">{error}</p>}
        <div className="-mx-6 -mb-4 flex justify-end gap-2 border-t border-neutral-200 bg-neutral-50/60 px-6 py-4 dark:border-neutral-800 dark:bg-neutral-900/40">
          <button type="button" className={BUTTON_SECONDARY} onClick={onClose}>
            Abbrechen
          </button>
          <button type="submit" className={BUTTON_PRIMARY} disabled={busy || !name.trim()}>
            Erstellen
          </button>
        </div>
      </form>
    </Modal>
  );
}

function SecretDialog({ result, me, onClose }: { result: { key: ApiKey; secret: string } | null; me: Me; onClose: () => void }) {
  return (
    <Modal
      open={result !== null}
      onClose={() => {}}
      size="lg"
      title={result ? `„${result.key.name}“ ist bereit` : ""}
      description={
        <>
          Kopiere den Schlüssel jetzt. Er wird <strong className="font-semibold text-neutral-700 dark:text-neutral-200">nur dieses eine Mal</strong>{" "}
          angezeigt und lässt sich nicht wiederherstellen.
        </>
      }
      footer={
        <button type="button" className={BUTTON_PRIMARY} onClick={onClose}>
          Fertig
        </button>
      }
    >
      {result && (
        <div className="space-y-4">
          <div className="flex items-center gap-2 rounded-xl border border-neutral-200 bg-neutral-50 p-1 pl-3 dark:border-neutral-800 dark:bg-neutral-950">
            <code className="min-w-0 flex-1 select-all break-all py-2 font-mono text-sm text-neutral-900 dark:text-neutral-100">
              {result.secret}
            </code>
            <CopyButton text={result.secret} label="Kopieren" />
          </div>
          <p className="text-xs text-neutral-500 dark:text-neutral-400">
            Für opencode speicherst du ihn am einfachsten in <code className="font-mono">~/.config/opencode/wingman.key</code>. Die
            API-Adresse ist <code className="font-mono">{me.apiBase}</code>.
          </p>
        </div>
      )}
    </Modal>
  );
}

function CodeBlock({ code }: { code: string }) {
  return (
    <div className="group relative">
      <pre className="overflow-x-auto rounded-xl border border-neutral-200 bg-neutral-50 p-4 pr-12 font-mono text-xs leading-relaxed text-neutral-800 dark:border-neutral-800 dark:bg-neutral-950 dark:text-neutral-200">
        {code}
      </pre>
      <CopyButton text={code} className="absolute top-3 right-3" />
    </div>
  );
}

function UsagePanel({ me }: { me: Me }) {
  const config = `{
  "provider": {
    "wingman": {
      "npm": "@ai-sdk/openai-compatible",
      "name": "Wingman",
      "options": {
        "baseURL": "${me.apiBase}",
        "apiKey": "{file:~/.config/opencode/wingman.key}"
      },
      "models": {
        "qwen4": { "name": "Qwen4 35B", "tool_call": true, "reasoning": true },
        "glm": { "name": "GLM 5.3", "tool_call": true, "reasoning": true }
      }
    }
  }
}`;
  const test = `curl ${me.apiBase}/models \\
  -H "Authorization: Bearer $(cat ~/.config/opencode/wingman.key)"`;

  return (
    <Panel
      title="So nutzt du den Schlüssel"
      description={
        <>
          Die API ist OpenAI-kompatibel und unter <code className="font-mono">{me.apiBase}</code> erreichbar.
        </>
      }
    >
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="min-w-0">
          <h3 className="mb-2 flex items-center gap-2 text-sm font-medium text-neutral-900 dark:text-neutral-100">
            <KeyRound size={15} /> opencode
          </h3>
          <p className="mb-3 text-xs text-neutral-500 dark:text-neutral-400">
            Schlüssel in <code className="font-mono">~/.config/opencode/wingman.key</code> speichern und in{" "}
            <code className="font-mono">opencode.json</code> ergänzen:
          </p>
          <CodeBlock code={config} />
        </div>
        <div className="min-w-0">
          <h3 className="mb-2 flex items-center gap-2 text-sm font-medium text-neutral-900 dark:text-neutral-100">
            <Terminal size={15} /> Test im Terminal
          </h3>
          <p className="mb-3 text-xs text-neutral-500 dark:text-neutral-400">Listet die verfügbaren Modelle auf:</p>
          <CodeBlock code={test} />
        </div>
      </div>
    </Panel>
  );
}
