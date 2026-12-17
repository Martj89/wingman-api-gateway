import { Ban, KeyRound, Lock, LockOpen, MoreHorizontal, Search, Trash2, Users } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api, type ApiKey, type Me, type User } from "@/lib/api";
import { confirm } from "@/lib/confirm";
import { formatDate, formatRelative } from "@/lib/format";
import { notify } from "@/lib/notify";
import { Avatar } from "@/ui/Avatar";
import { Empty, Loading, PageHeader, Panel, StatusBadge, Table, Td, Tr } from "@/ui/common";
import { DropdownMenu, DropdownMenuItem, MenuButton } from "@/ui/DropdownMenu";
import { Modal } from "@/ui/Modal";
import { SegmentedControl } from "@/ui/SegmentedControl";
import { BUTTON_DANGER, BUTTON_SECONDARY, ICON_BUTTON, INPUT, LABEL } from "@/ui/styles";

type Tab = "keys" | "users";

export function AdminPage({ me }: { me: Me }) {
  const [tab, setTab] = useState<Tab>("keys");
  return (
    <>
      <PageHeader
        title="Verwaltung"
        description="Alle Schlüssel und Benutzer. Widerrufen, löschen und sperren wirkt sofort."
        action={
          <div className="w-64">
            <SegmentedControl<Tab>
              ariaLabel="Ansicht"
              value={tab}
              onChange={setTab}
              options={[
                { value: "keys", label: "Schlüssel", icon: <KeyRound size={14} /> },
                { value: "users", label: "Benutzer", icon: <Users size={14} /> },
              ]}
            />
          </div>
        }
      />
      {tab === "keys" ? <AllKeys /> : <AllUsers me={me} />}
    </>
  );
}

function UserCell({ name, email }: { name: string; email: string }) {
  return (
    <div className="flex min-w-0 items-center gap-3">
      <Avatar name={name || email} size={28} />
      <div className="min-w-0">
        <div className="truncate font-medium text-neutral-900 dark:text-neutral-100">{name || email}</div>
        <div className="truncate text-xs text-neutral-500 dark:text-neutral-400">{email}</div>
      </div>
    </div>
  );
}

// ---------- Schlüssel ----------

function AllKeys() {
  const [keys, setKeys] = useState<ApiKey[] | null>(null);
  const [query, setQuery] = useState("");
  const [scope, setScope] = useState<"active" | "all">("active");

  const load = useCallback(() => {
    api.adminKeys(query, scope === "all").then(setKeys, (e) => notify.error("Schlüssel konnten nicht geladen werden", e));
  }, [query, scope]);

  useEffect(() => {
    const t = setTimeout(load, 200);
    return () => clearTimeout(t);
  }, [load]);

  return (
    <Panel>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <div className="relative min-w-60 flex-1">
          <Search size={16} className="pointer-events-none absolute top-1/2 left-3 z-10 -translate-y-1/2 text-neutral-400" />
          <input
            type="search"
            className={`${INPUT} pl-9`}
            placeholder="Suchen nach E-Mail, Name, Schlüsselname oder wmk_…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Suche"
          />
        </div>
        <div className="w-56">
          <SegmentedControl<"active" | "all">
            ariaLabel="Filter"
            value={scope}
            onChange={setScope}
            options={[
              { value: "active", label: "Aktive" },
              { value: "all", label: "Alle" },
            ]}
          />
        </div>
      </div>

      {keys === null ? (
        <Loading />
      ) : keys.length === 0 ? (
        <Empty icon={<KeyRound size={28} />}>{query ? "Keine passenden Schlüssel." : "Keine Schlüssel."}</Empty>
      ) : (
        <Table head={["Benutzer", "Schlüssel", "Erstellt", "Gültig bis", "Zuletzt benutzt", "Status", ""]}>
          {keys.map((k) => (
            <Tr key={k.id} muted={k.status !== "active"}>
              <Td>
                <UserCell name={k.userName} email={k.userEmail} />
              </Td>
              <Td>
                <div className="text-neutral-900 dark:text-neutral-100">{k.name}</div>
                <code className="font-mono text-xs text-neutral-500 dark:text-neutral-400">{k.prefix}…</code>
              </Td>
              <Td className="whitespace-nowrap">{formatDate(k.createdAt)}</Td>
              <Td className="whitespace-nowrap">{formatDate(k.expiresAt, "unbegrenzt")}</Td>
              <Td className="whitespace-nowrap">{formatRelative(k.lastUsedAt)}</Td>
              <Td>
                <StatusBadge status={k.status} />
                {k.revokedBy && (
                  <div className="mt-1 text-xs text-neutral-500 dark:text-neutral-400">von {k.revokedBy}</div>
                )}
              </Td>
              <Td className="w-10 text-right">
                <AdminKeyActions apiKey={k} onChanged={load} />
              </Td>
            </Tr>
          ))}
        </Table>
      )}
    </Panel>
  );
}

function AdminKeyActions({ apiKey, onChanged }: { apiKey: ApiKey; onChanged: () => void }) {
  const owner = apiKey.userName || apiKey.userEmail;
  const revoke = async () => {
    if (
      !(await confirm({
        title: `„${apiKey.name}“ widerrufen?`,
        message: `Der Schlüssel von ${owner} funktioniert sofort nicht mehr.`,
        confirmLabel: "Widerrufen",
        danger: true,
      }))
    )
      return;
    try {
      await api.adminRevokeKey(apiKey.id);
      notify.success("Schlüssel widerrufen", `${apiKey.name} von ${owner}`);
      onChanged();
    } catch (e) {
      notify.error("Widerrufen fehlgeschlagen", e);
    }
  };
  const remove = async () => {
    if (
      !(await confirm({
        title: `„${apiKey.name}“ löschen?`,
        message: `Der Schlüssel von ${owner} wird endgültig entfernt${apiKey.status === "active" ? " und funktioniert sofort nicht mehr" : ""}. Im Protokoll bleibt ein Eintrag.`,
        confirmLabel: "Löschen",
        danger: true,
      }))
    )
      return;
    try {
      await api.adminDeleteKey(apiKey.id);
      notify.success("Schlüssel gelöscht", `${apiKey.name} von ${owner}`);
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

// ---------- Benutzer ----------

function AllUsers({ me }: { me: Me }) {
  const [users, setUsers] = useState<User[] | null>(null);
  const [blocking, setBlocking] = useState<User | null>(null);

  const load = useCallback(() => {
    api.users().then(setUsers, (e) => notify.error("Benutzer konnten nicht geladen werden", e));
  }, []);
  useEffect(load, [load]);

  return (
    <Panel description="Benutzer erscheinen hier nach ihrer ersten Anmeldung. Eine Sperre blockiert alle Schlüssel des Benutzers, ohne sie zu löschen.">
      {users === null ? (
        <Loading />
      ) : users.length === 0 ? (
        <Empty icon={<Users size={28} />}>Noch keine Benutzer.</Empty>
      ) : (
        <Table head={["Benutzer", "Aktive Schlüssel", "Letzte Anmeldung", "Letzte API-Nutzung", "Status", ""]}>
          {users.map((u) => (
            <Tr key={u.sub}>
              <Td>
                <UserCell name={u.name} email={u.email} />
              </Td>
              <Td>{u.activeKeys}</Td>
              <Td className="whitespace-nowrap">{formatRelative(u.lastLoginAt)}</Td>
              <Td className="whitespace-nowrap">{formatRelative(u.lastUsedAt)}</Td>
              <Td>
                <StatusBadge status={u.disabled ? "blocked" : "active"} />
                {u.disabled && (
                  <div className="mt-1 max-w-56 text-xs text-neutral-500 dark:text-neutral-400">
                    {u.disabledBy === "keycloak-sync" ? "Keycloak" : u.disabledBy}
                    {u.disabledReason && `: ${u.disabledReason}`}
                  </div>
                )}
              </Td>
              <Td className="w-10 text-right">
                <UserActions user={u} self={u.email === me.email} onBlock={() => setBlocking(u)} onChanged={load} />
              </Td>
            </Tr>
          ))}
        </Table>
      )}
      <BlockDialog
        user={blocking}
        onClose={() => setBlocking(null)}
        onDone={() => {
          setBlocking(null);
          load();
        }}
      />
    </Panel>
  );
}

function UserActions({ user, self, onBlock, onChanged }: { user: User; self: boolean; onBlock: () => void; onChanged: () => void }) {
  const who = user.name || user.email;
  const enable = async () => {
    try {
      await api.enableUser(user.sub);
      notify.success("Benutzer entsperrt", who);
      onChanged();
    } catch (e) {
      notify.error("Entsperren fehlgeschlagen", e);
    }
  };
  const revokeAll = async () => {
    if (
      !(await confirm({
        title: `Alle Schlüssel von ${who} widerrufen?`,
        message: `${user.activeKeys} aktive Schlüssel funktionieren sofort nicht mehr. Das lässt sich nicht rückgängig machen.`,
        confirmLabel: "Alle widerrufen",
        danger: true,
      }))
    )
      return;
    try {
      const { revoked } = await api.revokeAll(user.sub);
      notify.success(`${revoked} Schlüssel widerrufen`, who);
      onChanged();
    } catch (e) {
      notify.error("Widerrufen fehlgeschlagen", e);
    }
  };

  if (self && user.activeKeys === 0) return null;
  return (
    <DropdownMenu
      anchor="bottom end"
      panelClassName="min-w-56"
      trigger={
        <MenuButton className={ICON_BUTTON} aria-label={`Aktionen für ${who}`}>
          <MoreHorizontal size={18} />
        </MenuButton>
      }
    >
      {user.disabled ? (
        <DropdownMenuItem icon={<LockOpen size={16} />} onClick={enable}>
          Entsperren
        </DropdownMenuItem>
      ) : (
        !self && (
          <DropdownMenuItem icon={<Lock size={16} />} onClick={onBlock}>
            Sperren…
          </DropdownMenuItem>
        )
      )}
      {user.activeKeys > 0 && (
        <DropdownMenuItem icon={<Ban size={16} />} destructive onClick={revokeAll}>
          Alle Schlüssel widerrufen
        </DropdownMenuItem>
      )}
    </DropdownMenu>
  );
}

function BlockDialog({ user, onClose, onDone }: { user: User | null; onClose: () => void; onDone: () => void }) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => setReason(""), [user]);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) return;
    setBusy(true);
    try {
      await api.disableUser(user.sub, reason.trim());
      notify.success("Benutzer gesperrt", user.name || user.email);
      onDone();
    } catch (err) {
      notify.error("Sperren fehlgeschlagen", err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={user !== null}
      onClose={onClose}
      title={`${user?.name || user?.email || ""} sperren?`}
      description="Alle Schlüssel dieses Benutzers funktionieren sofort nicht mehr. Sie bleiben erhalten und gehen nach dem Entsperren wieder."
    >
      <form onSubmit={submit}>
        <label htmlFor="block-reason" className={LABEL}>
          Grund (optional, erscheint im Protokoll)
        </label>
        <input
          id="block-reason"
          className={INPUT}
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          maxLength={200}
          autoComplete="off"
          autoFocus
        />
        <div className="-mx-6 mt-4 -mb-4 flex justify-end gap-2 border-t border-neutral-200 bg-neutral-50/60 px-6 py-4 dark:border-neutral-800 dark:bg-neutral-900/40">
          <button type="button" className={BUTTON_SECONDARY} onClick={onClose}>
            Abbrechen
          </button>
          <button type="submit" className={BUTTON_DANGER} disabled={busy}>
            Sperren
          </button>
        </div>
      </form>
    </Modal>
  );
}
