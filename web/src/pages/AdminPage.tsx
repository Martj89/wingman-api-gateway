import { Ban, KeyRound, Lock, LockOpen, MoreHorizontal, Search, Trash2, TriangleAlert, Users } from "lucide-react";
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
        title="Administration"
        description="All keys and users. Revoking, deleting and blocking take effect immediately."
        action={
          <div className="w-64">
            <SegmentedControl<Tab>
              ariaLabel="View"
              value={tab}
              onChange={setTab}
              options={[
                { value: "keys", label: "Keys", icon: <KeyRound size={14} /> },
                { value: "users", label: "Users", icon: <Users size={14} /> },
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

// ---------- Keys ----------

function AllKeys() {
  const [keys, setKeys] = useState<ApiKey[] | null>(null);
  const [query, setQuery] = useState("");
  const [scope, setScope] = useState<"active" | "all">("active");

  const load = useCallback(() => {
    api.adminKeys(query, scope === "all").then(setKeys, (e) => notify.error("Could not load keys", e));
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
            placeholder="Search by email, name, key name or wmk_…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label="Search"
          />
        </div>
        <div className="w-56">
          <SegmentedControl<"active" | "all">
            ariaLabel="Filter"
            value={scope}
            onChange={setScope}
            options={[
              { value: "active", label: "Active" },
              { value: "all", label: "All" },
            ]}
          />
        </div>
      </div>

      {keys === null ? (
        <Loading />
      ) : keys.length === 0 ? (
        <Empty icon={<KeyRound size={28} />}>{query ? "No matching keys." : "No keys."}</Empty>
      ) : (
        <Table head={["User", "Key", "Created", "Expires", "Last used", "Status", ""]}>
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
              <Td className="whitespace-nowrap">
                {k.expiresAt || k.status !== "active" ? (
                  formatDate(k.expiresAt, "never")
                ) : (
                  <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400" title="This key never expires">
                    <TriangleAlert size={14} /> never
                  </span>
                )}
              </Td>
              <Td className="whitespace-nowrap">{formatRelative(k.lastUsedAt)}</Td>
              <Td>
                <StatusBadge status={k.status} />
                {k.revokedBy && <div className="mt-1 text-xs text-neutral-500 dark:text-neutral-400">by {k.revokedBy}</div>}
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
        title: `Revoke "${apiKey.name}"?`,
        message: `${owner}'s key stops working immediately.`,
        confirmLabel: "Revoke",
        danger: true,
      }))
    )
      return;
    try {
      await api.adminRevokeKey(apiKey.id);
      notify.success("Key revoked", `${apiKey.name} of ${owner}`);
      onChanged();
    } catch (e) {
      notify.error("Revoking failed", e);
    }
  };
  const remove = async () => {
    if (
      !(await confirm({
        title: `Delete "${apiKey.name}"?`,
        message: `${owner}'s key is removed permanently${apiKey.status === "active" ? " and stops working immediately" : ""}. An entry remains in the audit log.`,
        confirmLabel: "Delete",
        danger: true,
      }))
    )
      return;
    try {
      await api.adminDeleteKey(apiKey.id);
      notify.success("Key deleted", `${apiKey.name} of ${owner}`);
      onChanged();
    } catch (e) {
      notify.error("Deleting failed", e);
    }
  };
  return (
    <DropdownMenu
      anchor="bottom end"
      panelClassName="min-w-48"
      trigger={
        <MenuButton className={ICON_BUTTON} aria-label={`Actions for ${apiKey.name}`}>
          <MoreHorizontal size={18} />
        </MenuButton>
      }
    >
      {apiKey.status === "active" && (
        <DropdownMenuItem icon={<Ban size={16} />} onClick={revoke}>
          Revoke
        </DropdownMenuItem>
      )}
      <DropdownMenuItem icon={<Trash2 size={16} />} destructive onClick={remove}>
        Delete
      </DropdownMenuItem>
    </DropdownMenu>
  );
}

// ---------- Users ----------

function AllUsers({ me }: { me: Me }) {
  const [users, setUsers] = useState<User[] | null>(null);
  const [blocking, setBlocking] = useState<User | null>(null);

  const load = useCallback(() => {
    api.users().then(setUsers, (e) => notify.error("Could not load users", e));
  }, []);
  useEffect(load, [load]);

  return (
    <Panel description="Users appear here after their first login. Blocking a user blocks all of their keys without deleting them.">
      {users === null ? (
        <Loading />
      ) : users.length === 0 ? (
        <Empty icon={<Users size={28} />}>No users yet.</Empty>
      ) : (
        <Table head={["User", "Active keys", "Last login", "Last API use", "Status", ""]}>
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
      notify.success("User unblocked", who);
      onChanged();
    } catch (e) {
      notify.error("Unblocking failed", e);
    }
  };
  const revokeAll = async () => {
    if (
      !(await confirm({
        title: `Revoke all keys of ${who}?`,
        message: `${user.activeKeys} active ${user.activeKeys === 1 ? "key stops" : "keys stop"} working immediately. This cannot be undone.`,
        confirmLabel: "Revoke all",
        danger: true,
      }))
    )
      return;
    try {
      const { revoked } = await api.revokeAll(user.sub);
      notify.success(`${revoked} ${revoked === 1 ? "key" : "keys"} revoked`, who);
      onChanged();
    } catch (e) {
      notify.error("Revoking failed", e);
    }
  };

  if (self && user.activeKeys === 0) return null;
  return (
    <DropdownMenu
      anchor="bottom end"
      panelClassName="min-w-56"
      trigger={
        <MenuButton className={ICON_BUTTON} aria-label={`Actions for ${who}`}>
          <MoreHorizontal size={18} />
        </MenuButton>
      }
    >
      {user.disabled ? (
        <DropdownMenuItem icon={<LockOpen size={16} />} onClick={enable}>
          Unblock
        </DropdownMenuItem>
      ) : (
        !self && (
          <DropdownMenuItem icon={<Lock size={16} />} onClick={onBlock}>
            Block…
          </DropdownMenuItem>
        )
      )}
      {user.activeKeys > 0 && (
        <DropdownMenuItem icon={<Ban size={16} />} destructive onClick={revokeAll}>
          Revoke all keys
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
      notify.success("User blocked", user.name || user.email);
      onDone();
    } catch (err) {
      notify.error("Blocking failed", err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={user !== null}
      onClose={onClose}
      title={`Block ${user?.name || user?.email || ""}?`}
      description="All of this user's keys stop working immediately. They are kept and work again after unblocking."
    >
      <form onSubmit={submit}>
        <label htmlFor="block-reason" className={LABEL}>
          Reason (optional, shown in the audit log)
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
            Cancel
          </button>
          <button type="submit" className={BUTTON_DANGER} disabled={busy}>
            Block
          </button>
        </div>
      </form>
    </Modal>
  );
}
